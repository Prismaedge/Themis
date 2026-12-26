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
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

type guardrailService struct {
	engine        *themis.Engine
	semantic      *themis.SemanticModel
	semanticSlots chan struct{}
	token         string
	requests      atomic.Uint64
	failures      atomic.Uint64
	busy          atomic.Uint64
	evaluated     atomic.Uint64
	latency       atomic.Int64
}

func modelTimeout() time.Duration {
	seconds, err := strconv.Atoi(os.Getenv("THEMIS_GUARDRAIL_MODEL_TIMEOUT_SECONDS"))
	if err != nil || seconds < 30 || seconds > 600 {
		return 120 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

func semanticModelFromEnvironment() *themis.SemanticModel {
	return &themis.SemanticModel{
		Endpoint:    os.Getenv("THEMIS_GUARDRAIL_MODEL_URL"),
		APIStyle:    os.Getenv("THEMIS_GUARDRAIL_MODEL_API_STYLE"),
		Model:       os.Getenv("THEMIS_GUARDRAIL_MODEL"),
		BearerToken: os.Getenv("THEMIS_GUARDRAIL_MODEL_TOKEN"),
		Threads:     16,
		Timeout:     modelTimeout(),
	}
}

func main() {
	rulesDir := os.Getenv("THEMIS_RULES_DIR")
	engine, err := themis.NewEngine(themis.Options{RulesDir: rulesDir, Mode: "balanced", EndpointID: "themis-guardrail", FailClosed: true})
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()
	semantic := semanticModelFromEnvironment()
	service := &guardrailService{engine: engine, semantic: semantic, semanticSlots: make(chan struct{}, 1), token: os.Getenv("THEMIS_GUARDRAIL_TOKEN")}
	settingsURL := os.Getenv("THEMIS_MANAGEMENT_GUARDRAIL_SETTINGS_URL")
	if settingsURL == "" {
		settingsURL = "http://management:8787/api/guardrail/settings"
	}
	if err := loadSemanticSettings(settingsURL, service.token, semantic); err != nil {
		log.Printf("Guardrail settings recovery unavailable; using bounded defaults: %v", err)
		go func() {
			for attempt := 0; attempt < 12; attempt++ {
				time.Sleep(5 * time.Second)
				if err := loadSemanticSettings(settingsURL, service.token, semantic); err == nil {
					log.Print("Guardrail settings recovered from Management")
					return
				}
			}
			log.Print("Guardrail settings recovery exhausted; retaining bounded settings")
		}()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok", "service": "themis-guardrail", "policy_hash": engine.PolicyHash(), "evaluation_mode": "shadow", "semantic_evaluator": service.semanticName()})
	})
	mux.HandleFunc("GET /metrics", service.authorized(service.metrics))
	mux.HandleFunc("GET /api/guardrail/config", service.authorized(service.getSemanticConfig))
	mux.HandleFunc("PUT /api/guardrail/config", service.authorized(service.updateSemanticConfig))
	mux.HandleFunc("POST /evaluate", service.authorized(service.evaluate))
	server := &http.Server{Addr: ":9080", Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: modelTimeout() + 20*time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	log.Print("Themis Guardrail listening on :9080")
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func (s *guardrailService) semanticName() string {
	if s.semantic.Configured() {
		return s.semantic.Model
	}
	return "unconfigured"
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
	var request themis.GuardrailRequest
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil || (request.EvaluationMode != "" && request.EvaluationMode != "shadow") {
		s.failures.Add(1)
		writeJSON(w, 400, map[string]string{"error": "invalid Guardrail request"})
		return
	}
	flow := request.ToFlow()
	analysis, err := s.engine.Enrich(r.Context(), flow, request.Attribution)
	if err != nil {
		s.failures.Add(1)
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	status := "semantic_unconfigured"
	message := "Independent semantic evaluator is not configured; no duplicate Pipelock scan was performed"
	if s.semantic.Configured() {
		status = "semantic_busy"
		message = "Semantic evaluation slot is occupied; this event remains observation-only"
		select {
		case s.semanticSlots <- struct{}{}:
			analysis, err = s.semantic.Evaluate(r.Context(), flow, request.Attribution)
			<-s.semanticSlots
			if err != nil {
				s.failures.Add(1)
				log.Printf("Semantic evaluation failed: %v", err)
				writeJSON(w, 503, map[string]string{"error": "semantic evaluator unavailable"})
				return
			}
			s.evaluated.Add(1)
			status = "evaluated_shadow"
			message = "Independent semantic shadow evaluation completed without enforcement"
		default:
			s.busy.Add(1)
		}
	}
	writeJSON(w, 200, map[string]any{"action": "observe", "findings": analysis.Findings, "intent": analysis.Intent, "status": status, "evaluation_mode": "shadow", "message": message})
}

func (s *guardrailService) metrics(w http.ResponseWriter, _ *http.Request) {
	requests := s.requests.Load()
	average := int64(0)
	if requests > 0 {
		average = s.latency.Load() / int64(requests)
	}
	writeJSON(w, 200, map[string]any{"requests": requests, "failures": s.failures.Load(), "semantic_busy": s.busy.Load(), "semantic_evaluated": s.evaluated.Load(), "average_latency_ms": average})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

var _ = context.Background
