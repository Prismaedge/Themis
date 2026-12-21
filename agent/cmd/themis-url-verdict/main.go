// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Prismaedge/Themis/agent/themis/urlfeed"
)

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

func run() error {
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
	server := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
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
