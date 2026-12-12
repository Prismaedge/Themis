// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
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

const (
	firewallQueueSize      = 512
	firewallWorkers        = 4
	firewallProcessTimeout = 110 * time.Second
)

func guardrailAnalysisTimeout() time.Duration {
	seconds, err := strconv.Atoi(os.Getenv("THEMIS_GUARDRAIL_MODEL_TIMEOUT_SECONDS"))
	if err != nil || seconds < 30 || seconds > 600 {
		return 130 * time.Second
	}
	return time.Duration(seconds) * time.Second
}

type firewallService struct {
	engine     *themis.Engine
	presidio   *themis.PresidioAnalyzer
	management themis.EvidenceSink
	sessions   *sessionCoordinator
	queue      chan themis.Event
	token      string
	accepted   atomic.Uint64
	failures   atomic.Uint64
	queued     atomic.Int64
}

func main() {
	managementToken := os.Getenv("THEMIS_MANAGEMENT_TOKEN")
	presidioURL := envOrDefault("THEMIS_PRESIDIO_URL", "http://presidio:3000")
	guardrailURL := envOrDefault("THEMIS_GUARDRAIL_URL", "http://guardrail:9080/evaluate")
	managementURL := envOrDefault("THEMIS_MANAGEMENT_URL", "http://management:8787/api/events")
	rulesDir := os.Getenv("THEMIS_RULES_DIR")
	if rulesDir == "" {
		rulesDir = "/tmp/themis-rules"
	}
	presidio := &themis.PresidioAnalyzer{AnalyzerURL: presidioURL, BearerToken: firstNonEmpty(os.Getenv("THEMIS_PRESIDIO_TOKEN"), managementToken)}
	settingsURL := envOrDefault("THEMIS_MANAGEMENT_SETTINGS_URL", "http://management:8787/api/presidio/settings")
	if err := loadPresidioSettings(settingsURL, managementToken, presidio); err != nil {
		log.Printf("Presidio settings recovery unavailable; using Balanced defaults: %v", err)
	}
	guardrail := &themis.GuardrailAnalyzer{URL: guardrailURL, BearerToken: firstNonEmpty(os.Getenv("THEMIS_GUARDRAIL_TOKEN"), managementToken), Timeout: guardrailAnalysisTimeout()}
	engine, err := themis.NewEngine(themis.Options{
		Mode: "audit", RulesDir: rulesDir, EndpointID: "themis-firewall", IncludeRedactedContent: true,
		Analyzers: []themis.Analyzer{presidio},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer engine.Close()
	managementSink := &themis.HTTPEvidenceSink{SinkName: "themis_management", URL: managementURL, BearerToken: managementToken, Client: &http.Client{Timeout: 60 * time.Second}}
	queuedManagement, err := themis.WithOfflineQueue(managementSink)
	if err != nil {
		log.Fatal(err)
	}
	if closer, ok := queuedManagement.(interface{ Close() error }); ok {
		defer func() { _ = closer.Close() }()
	}
	service := &firewallService{
		engine:     engine,
		presidio:   presidio,
		management: queuedManagement,
		queue:      make(chan themis.Event, firewallQueueSize), token: managementToken,
	}
	service.sessions = newSessionCoordinator(guardrail, service.management, defaultSessionDebounce)
	defer service.sessions.Close()
	workerDone := make(chan struct{}, firewallWorkers)
	for range firewallWorkers {
		go func() {
			for event := range service.queue {
				service.queued.Add(-1)
				service.process(event)
			}
			workerDone <- struct{}{}
		}()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		pending, sessionQueue, evaluated, failures, dropped := service.sessions.Stats()
		writeFirewallJSON(w, 200, map[string]any{"status": "ok", "service": "themis-firewall", "version": "0.1.10", "queued": service.queued.Load(), "workers": firewallWorkers, "session_pending": pending, "session_queue": sessionQueue, "session_evaluated": evaluated, "session_failures": failures, "session_dropped": dropped})
	})
	mux.HandleFunc("GET /metrics", service.authorized(func(w http.ResponseWriter, _ *http.Request) {
		pending, sessionQueue, evaluated, failures, dropped := service.sessions.Stats()
		writeFirewallJSON(w, 200, map[string]any{"accepted": service.accepted.Load(), "failures": service.failures.Load(), "queued": service.queued.Load(), "workers": firewallWorkers, "session_pending": pending, "session_queue": sessionQueue, "session_evaluated": evaluated, "session_failures": failures, "session_dropped": dropped})
	}))
	mux.HandleFunc("GET /api/presidio/config", service.authorized(service.getPresidioConfig))
	mux.HandleFunc("PUT /api/presidio/config", service.authorized(service.updatePresidioConfig))
	mux.HandleFunc("POST /api/events", service.authorized(service.acceptEvent))
	server := &http.Server{Addr: ":8765", Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		close(service.queue)
	}()
	log.Print("Themis AI Firewall event enrichment listening on :8765")
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	for range firewallWorkers {
		<-workerDone
	}
}

func envOrDefault(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func (s *firewallService) authorized(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" && r.Header.Get("Authorization") != "Bearer "+s.token {
			writeFirewallJSON(w, 401, map[string]string{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

func (s *firewallService) acceptEvent(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var event themis.Event
	decoder := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil || event.EventID == "" || event.EndpointID == "" {
		writeFirewallJSON(w, 400, map[string]string{"error": "invalid Themis event"})
		return
	}
	select {
	case s.queue <- event:
		s.accepted.Add(1)
		s.queued.Add(1)
		writeFirewallJSON(w, 202, map[string]any{"accepted": true, "event_id": event.EventID})
	default:
		writeFirewallJSON(w, 503, map[string]string{"error": "AI Firewall analysis queue is full"})
	}
}

func (s *firewallService) process(event themis.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), firewallProcessTimeout)
	defer cancel()
	if firewallNeedsEnrichment(event) {
		flow := themis.Flow{
			ID: event.Decision.ID, SessionID: event.Decision.SessionID,
			Transport: event.Decision.Transport, Direction: event.Decision.Direction,
			Host: event.Decision.Host, Text: event.RedactedText,
			ToolMethod: event.Decision.ToolMethod, ServiceName: event.Decision.Attribution.ServiceName,
			IdentitySource:   event.Decision.Attribution.IdentitySource,
			EvidenceFindings: event.Decision.Findings, PolicyHash: event.PolicyHash,
		}
		analysis, err := s.engine.Enrich(ctx, flow, event.Decision.Attribution)
		if err != nil {
			event.Decision.Findings = append(event.Decision.Findings, themis.Finding{Source: "ai_firewall", Kind: "analyzer_unavailable", Severity: "low", Action: "observe", Description: "Server-side analysis did not complete"})
		} else {
			event.Decision.Findings = mergeFirewallFindings(event.Decision.Findings, analysis.Findings)
			if event.Decision.Intent == nil {
				event.Decision.Intent = analysis.Intent
			}
			event.Decision.Coverage.Note = "Server-side AI Firewall analyzer-only enrichment completed"
		}
	}
	if err := s.management.Record(ctx, event); err != nil {
		s.failures.Add(1)
		log.Printf("Themis event delivery failed: event_id=%s error=%v", event.EventID, err)
	} else if firewallNeedsEnrichment(event) && s.sessions != nil {
		s.sessions.Submit(event)
	}
}

func mergeFirewallFindings(existing, additional []themis.Finding) []themis.Finding {
	seen := make(map[string]struct{}, len(existing))
	for _, finding := range existing {
		seen[firewallFindingKey(finding)] = struct{}{}
	}
	for _, finding := range additional {
		key := firewallFindingKey(finding)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		existing = append(existing, finding)
	}
	return existing
}

func firewallFindingKey(finding themis.Finding) string {
	return finding.Source + "\x00" + finding.Kind + "\x00" + finding.RuleID + "\x00" + finding.Description
}

func loadPresidioSettings(endpoint, token string, analyzer *themis.PresidioAnalyzer) error {
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("management Presidio settings request failed")
	}
	var settings themis.PresidioSettings
	if err := json.NewDecoder(io.LimitReader(response.Body, 16*1024)).Decode(&settings); err != nil {
		return err
	}
	return analyzer.Configure(settings)
}

func (s *firewallService) getPresidioConfig(w http.ResponseWriter, _ *http.Request) {
	writeFirewallJSON(w, 200, s.presidio.CurrentSettings())
}

func (s *firewallService) updatePresidioConfig(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var settings themis.PresidioSettings
	decoder := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		writeFirewallJSON(w, 400, map[string]string{"error": "invalid Presidio settings"})
		return
	}
	if err := s.presidio.Configure(settings); err != nil {
		writeFirewallJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeFirewallJSON(w, 200, s.presidio.CurrentSettings())
}

func writeFirewallJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		log.Printf("write response failed: %v", err)
	}
}

func firewallNeedsEnrichment(event themis.Event) bool {
	return event.RedactedText != "" && !event.Decision.Coverage.SkipEnrichment
}
