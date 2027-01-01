// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Prismaedge/Themis/agent/themis/urlfeed"
)

const urlVerdictWriteTimeout = 60 * time.Second

func validListenAddress(listen string, tlsEnabled bool) error {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("invalid listen address")
	}
	ip := net.ParseIP(host)
	if !tlsEnabled && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("non-loopback URL verdict service requires TLS")
	}
	return nil
}

func runImport(args []string) error {
	flags := flag.NewFlagSet("import", flag.ContinueOnError)
	database := flags.String("db", "url-verdict.db", "SQLite verdict database path")
	filePath := flags.String("file", "", "Verified text snapshot path")
	name := flags.String("name", "", "Imported source name")
	kind := flags.String("kind", "domain", "Snapshot entry kind: domain or url")
	license := flags.String("license", "", "Snapshot license")
	expected := flags.String("sha256", "", "Expected snapshot SHA-256")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *filePath == "" || *name == "" || *license == "" {
		return fmt.Errorf("snapshot file, source name, and license are required")
	}
	expectedValue := strings.ToLower(strings.TrimSpace(*expected))
	decoded, err := hex.DecodeString(expectedValue)
	if err != nil || len(decoded) != 32 {
		return fmt.Errorf("a valid expected SHA-256 is required")
	}
	file, err := os.Open(*filePath)
	if err != nil {
		return err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || stat.Size() <= 0 || stat.Size() > 128*1024*1024 {
		return fmt.Errorf("snapshot is empty or exceeds the 128 MiB limit")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return err
	}
	actual := hex.EncodeToString(hash.Sum(nil))
	if actual != expectedValue {
		return fmt.Errorf("snapshot SHA-256 mismatch; existing data was preserved")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*database), 0700); err != nil {
		return err
	}
	store, err := urlfeed.Open(*database)
	if err != nil {
		return err
	}
	defer store.Close()
	feed := urlfeed.TextFeed{Name: *name, Kind: *kind, License: *license, ExpectedSHA256: actual}
	return urlfeed.ImportTextReader(context.Background(), store, feed, file)
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "import" {
		return runImport(os.Args[2:])
	}
	listen := flag.String("listen", "127.0.0.1:8790", "Authenticated verdict API listen address")
	database := flag.String("db", "url-verdict.db", "SQLite verdict database path")
	tlsCert := flag.String("tls-cert", "", "TLS certificate path for non-loopback deployment")
	tlsKey := flag.String("tls-key", "", "TLS private key path")
	update := flag.Bool("update", false, "Enable scheduled UT1 and Phishing.Database updates")
	flag.Parse()
	if flag.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	token := os.Getenv("THEMIS_URL_VERDICT_TOKEN")
	if len(token) < 16 || len(token) > 256 {
		return fmt.Errorf("THEMIS_URL_VERDICT_TOKEN must contain 16–256 characters")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return fmt.Errorf("both TLS certificate and key are required")
	}
	if err := validListenAddress(*listen, *tlsCert != ""); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*database), 0700); err != nil {
		return err
	}
	store, err := urlfeed.Open(*database)
	if err != nil {
		return err
	}
	defer store.Close()
	handler, err := urlfeed.NewHandler(store, token)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go urlfeed.RunController(ctx, store, &urlfeed.FeedClient{}, *update)
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: urlVerdictWriteTimeout, IdleTimeout: 60 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("Themis URL verdict service listening on %s", *listen)
	if *tlsCert != "" {
		err = server.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func main() {
	if err := run(); err != nil {
		log.Printf("Themis URL verdict service stopped: %v", err)
		os.Exit(1)
	}
}
