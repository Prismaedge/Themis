// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestFirewallEnrichesAndForwardsEvent(t *testing.T) {
	presidio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode([]map[string]any{{"entity_type": "PERSON", "start": 0, "end": 8, "score": 0.95}})
	}))
	defer presidio.Close()
	guardrail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"action": "allow", "findings": []map[string]any{{"kind": "prompt_injection", "severity": "high", "action": "observe", "description": "Prompt injection observed"}}})
	}))
	defer guardrail.Close()
	engine, err := themis.NewEngine(themis.Options{
		Mode: "audit", IncludeRedactedContent: true,
		Analyzers: []themis.Analyzer{
			&themis.PresidioAnalyzer{AnalyzerURL: presidio.URL},
			&themis.GuardrailAnalyzer{URL: guardrail.URL},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	managementEvents := make(chan themis.Event, 1)
	management := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event themis.Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		managementEvents <- event
		w.WriteHeader(http.StatusAccepted)
	}))
	defer management.Close()
	service := &firewallService{
		engine:     engine,
		management: &themis.HTTPEvidenceSink{SinkName: "themis_management", URL: management.URL},
	}
	event := themis.Event{
		EventID: "evt-firewall-test", EndpointID: "WIN-TEST", OccurredAt: time.Now().UTC(), RedactedText: "ordinary chat text",
		Decision: themis.Decision{
			ID: "flow-1", SessionID: "session-1", Verdict: themis.VerdictAllow,
			Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound,
			Attribution: themis.Attribution{Provider: "OpenAI"},
			Findings:    []themis.Finding{{Source: "pipelock", Kind: "secret_or_dlp", Description: "Local finding"}},
		},
	}
	service.process(event)
	select {
	case enriched := <-managementEvents:
		if enriched.Decision.Coverage.Note != "Server-side AI Firewall analyzer-only enrichment completed" {
			t.Fatalf("coverage = %+v", enriched.Decision.Coverage)
		}
		kinds := make(map[string]bool)
		for _, finding := range enriched.Decision.Findings {
			kinds[finding.Kind] = true
		}
		for _, kind := range []string{"secret_or_dlp", "pii", "prompt_injection"} {
			if !kinds[kind] {
				t.Fatalf("missing enriched finding %q: %+v", kind, enriched.Decision.Findings)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("enriched event was not forwarded")
	}
	if service.failures.Load() != 0 {
		t.Fatal("firewall recorded an unexpected delivery failure")
	}
}

func TestFirewallRejectsInvalidEvent(t *testing.T) {
	service := &firewallService{queue: make(chan themis.Event, 1)}
	request := httptest.NewRequest(http.MethodPost, "/api/events", nil)
	response := httptest.NewRecorder()
	service.acceptEvent(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("invalid event status = %d", response.Code)
	}
}

func TestFirewallQueueIsBounded(t *testing.T) {
	service := &firewallService{queue: make(chan themis.Event, 1)}
	service.queue <- themis.Event{EventID: "existing"}
	request := httptest.NewRequest(http.MethodPost, "/api/events", bytes.NewBufferString(`{"event_id":"evt-queue","endpoint_id":"WIN-TEST","decision":{}}`))
	response := httptest.NewRecorder()
	service.acceptEvent(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("full queue status = %d", response.Code)
	}
}

func TestMergeFirewallFindingsDeduplicates(t *testing.T) {
	finding := themis.Finding{Source: "guardrail", Kind: "prompt_injection", Description: "observed"}
	if got := mergeFirewallFindings([]themis.Finding{finding}, []themis.Finding{finding}); len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
}

var _ = context.Background

func TestPresidioConfigEndpoint(t *testing.T) {
	service := &firewallService{presidio: &themis.PresidioAnalyzer{}, token: "test-token"}
	update := httptest.NewRequest(http.MethodPut, "/api/presidio/config", bytes.NewBufferString(`{"contextual_mode":"strict","person_mode":"balanced","minimum_score":0.5}`))
	update.Header.Set("Authorization", "Bearer test-token")
	updated := httptest.NewRecorder()
	service.authorized(service.updatePresidioConfig)(updated, update)
	if updated.Code != http.StatusOK {
		t.Fatalf("update status = %d, body = %s", updated.Code, updated.Body.String())
	}
	var settings themis.PresidioSettings
	if err := json.Unmarshal(updated.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	if settings.ContextualMode != "strict" || settings.PersonMode != "balanced" || settings.MinimumScore != 0.5 {
		t.Fatalf("applied settings = %+v", settings)
	}

	invalid := httptest.NewRequest(http.MethodPut, "/api/presidio/config", bytes.NewBufferString(`{"contextual_mode":"invalid"}`))
	invalid.Header.Set("Authorization", "Bearer test-token")
	rejected := httptest.NewRecorder()
	service.authorized(service.updatePresidioConfig)(rejected, invalid)
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("invalid settings status = %d", rejected.Code)
	}
	if service.presidio.CurrentSettings().ContextualMode != "strict" {
		t.Fatal("rejected settings changed the active configuration")
	}
	unauthorized := httptest.NewRequest(http.MethodGet, "/api/presidio/config", nil)
	response := httptest.NewRecorder()
	service.authorized(service.getPresidioConfig)(response, unauthorized)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized config status = %d", response.Code)
	}
}

func TestLoadPresidioSettingsRecoversPersistedConfiguration(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"contextual_mode":"strict","person_mode":"suppress","minimum_score":0.75,"updated_at":"2026-11-27T00:00:00Z"}`))
	}))
	defer server.Close()
	analyzer := &themis.PresidioAnalyzer{}
	if err := loadPresidioSettings(server.URL, "test-token", analyzer); err != nil {
		t.Fatal(err)
	}
	settings := analyzer.CurrentSettings()
	if settings.ContextualMode != "strict" || settings.PersonMode != "suppress" || settings.MinimumScore != 0.75 {
		t.Fatalf("recovered settings = %+v", settings)
	}
}
