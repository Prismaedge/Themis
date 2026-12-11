// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestSessionCoordinatorEvaluatesOneCompletedTurnAndUpdatesOriginalEvents(t *testing.T) {
	var calls atomic.Uint64
	requests := make(chan themis.GuardrailRequest, 1)
	guardrail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var request themis.GuardrailRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		requests <- request
		_ = json.NewEncoder(w).Encode(map[string]any{
			"action": "observe", "findings": []themis.Finding{},
			"intent": map[string]any{"label": "Security or compliance validation", "origin": "inferred", "confidence": 0.9, "model_version": "test-model", "evaluated_at": time.Now().UTC()},
		})
	}))
	defer guardrail.Close()
	events := make(chan themis.Event, 4)
	management := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event themis.Event
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			t.Error(err)
		}
		events <- event
		w.WriteHeader(http.StatusAccepted)
	}))
	defer management.Close()
	coordinator := newSessionCoordinator(&themis.GuardrailAnalyzer{URL: guardrail.URL}, &themis.HTTPEvidenceSink{URL: management.URL}, 25*time.Millisecond)
	t.Cleanup(coordinator.Close)
	started := time.Now().UTC()
	outbound := themis.Event{
		EventID: "evt-outbound", EndpointID: "WIN-TEST", OccurredAt: started, PolicyHash: "policy-v1", RedactedText: "Benchmark this redacted task",
		Decision: themis.Decision{ID: "turn-1", SessionID: "session-1", Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, Host: "gemini.google.com", Attribution: themis.Attribution{Provider: "Gemini"}, Findings: []themis.Finding{}},
	}
	coordinator.Submit(outbound)
	for index := 1; index <= 20; index++ {
		inbound := themis.Event{
			EventID: "evt-inbound", EndpointID: "WIN-TEST", OccurredAt: started.Add(time.Duration(index) * time.Millisecond), RedactedText: strings.Repeat("x", index*10),
			Decision: themis.Decision{ID: "response-1", SessionID: "session-1", Transport: themis.TransportHTTP, Direction: themis.DirectionInbound, Host: "gemini.google.com", Attribution: themis.Attribution{Provider: "Gemini"}, Findings: []themis.Finding{}},
		}
		coordinator.Submit(inbound)
	}
	var request themis.GuardrailRequest
	select {
	case request = <-requests:
	case <-time.After(2 * time.Second):
		t.Fatal("completed turn was not evaluated")
	}
	if calls.Load() != 1 || request.Turn == nil || !request.Turn.Complete || request.Turn.InboundEvents != 20 || request.Turn.InboundText != "" {
		t.Fatalf("unexpected model request: calls=%d turn=%+v", calls.Load(), request.Turn)
	}
	if request.Turn.OutboundText != outbound.RedactedText || request.Attribution.Provider != "Gemini" || request.PolicyHash != "policy-v1" {
		t.Fatalf("turn context was not preserved: %+v", request)
	}
	updated := []themis.Event{<-events, <-events}
	if len(updated) != 2 || updated[0].EventID != "evt-outbound" || updated[1].EventID != "evt-inbound" {
		t.Fatalf("event updates duplicated or reordered: %+v", updated)
	}
	for _, event := range updated {
		if event.Decision.Intent == nil || event.Decision.Intent.Label != "Security or compliance validation" || event.Decision.Intent.EvaluatedAt.IsZero() {
			t.Fatalf("intent was not attached to %s: %+v", event.EventID, event.Decision.Intent)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("streaming chunks produced %d model calls", calls.Load())
	}
}

func TestSessionCoordinatorSkipsDeclaredIntent(t *testing.T) {
	coordinator := newSessionCoordinator(&themis.GuardrailAnalyzer{}, nil, 10*time.Millisecond)
	t.Cleanup(coordinator.Close)
	coordinator.Submit(themis.Event{EventID: "evt-declared", EndpointID: "WIN-TEST", RedactedText: "redacted", Decision: themis.Decision{SessionID: "session-declared", Direction: themis.DirectionOutbound, Intent: &themis.IntentAssessment{Label: "Declared task", Origin: "declared"}}})
	pending, queued, _, _, _ := coordinator.Stats()
	if pending != 0 || queued != 0 {
		t.Fatalf("declared intent was sent for inferred evaluation: pending=%d queued=%d", pending, queued)
	}
}
