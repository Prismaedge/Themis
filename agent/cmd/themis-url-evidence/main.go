// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/Prismaedge/Themis/agent/themis/urlevidence"
)

func main() {
	listen := flag.String("listen", "0.0.0.0:8791", "HTTPS evidence listener")
	certificate := flag.String("tls-cert", "", "TLS certificate chain")
	privateKey := flag.String("tls-key", "", "TLS private key")
	flag.Parse()
	if *certificate == "" || *privateKey == "" {
		log.Fatal("both TLS certificate and private key are required")
	}
	token := os.Getenv("THEMIS_URL_EVIDENCE_TOKEN")
	handler, err := urlevidence.NewHandler(token)
	if err != nil {
		log.Fatal("invalid URL evidence service configuration")
	}
	server := &http.Server{
		Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	log.Printf("Themis URL evidence service listening")
	if err := server.ListenAndServeTLS(*certificate, *privateKey); err != nil && err != http.ErrServerClosed {
		log.Fatal("URL evidence service stopped")
	}
}
