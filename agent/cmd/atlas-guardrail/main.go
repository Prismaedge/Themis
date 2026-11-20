// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Prismaedge/Atlas/agent/atlas"
)

type guardrailService struct {
	engine   *atlas.Engine
	token    string
	requests atomic.Uint64
	failures atomic.Uint64
	latency  atomic.Int64
}

func main() {
	rulesDir := os.Getenv("ATLAS_RULES_DIR")
	engine, err := atlas.NewEngine(atlas.Options{RulesDir: rulesDir, Mode: "balanced", EndpointID: "atlas-guardrail", FailClosed: true})
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()
	service := &guardrailService{engine: engine, token: os.Getenv("ATLAS_GUARDRAIL_TOKEN")}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok", "service": "atlas-guardrail", "policy_hash": engine.PolicyHash()})
	})
	mux.HandleFunc("GET /metrics", service.authorized(service.metrics))
	mux.HandleFunc("POST /evaluate", service.authorized(service.evaluate))
	server := &http.Server{Addr: ":9080", Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	log.Print("Atlas Guardrail listening on :9080")
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func (s *guardrailService) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && r.Header.Get("Authorization") != "Bearer "+s.token {
			writeJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *guardrailService) evaluate(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	s.requests.Add(1)
	defer func() { s.latency.Add(time.Since(started).Milliseconds()) }()
	defer r.Body.Close()
	var flow atlas.Flow
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&flow); err != nil {
		s.failures.Add(1)
		writeJSON(w, 400, map[string]string{"error": "invalid flow JSON"})
		return
	}
	decision, err := s.engine.Inspect(r.Context(), flow)
	if err != nil {
		s.failures.Add(1)
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"action": decision.Verdict, "findings": decision.Findings, "message": "Atlas Guardrail evaluation completed"})
}

func (s *guardrailService) metrics(w http.ResponseWriter, _ *http.Request) {
	requests := s.requests.Load()
	average := int64(0)
	if requests > 0 {
		average = s.latency.Load() / int64(requests)
	}
	writeJSON(w, 200, map[string]any{"requests": requests, "failures": s.failures.Load(), "average_latency_ms": average})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}
