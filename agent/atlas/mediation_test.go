// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package atlas

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Prismaedge/Atlas/agent/internal/capture"
)

func TestMediationObserverExportsPrivacySafeEvent(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{EndpointID: "endpoint-1", Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "forward", Transport: "https", SessionID: "session-1", RequestID: "request-1",
		Request:           capture.CaptureRequest{Method: "POST", URL: "https://generativelanguage.googleapis.com/v1/models", BodySample: "sensitive-body"},
		EffectiveFindings: []capture.Finding{{Kind: capture.KindDLP, PatternName: "Test DLP", Action: "block", MatchText: "matched-secret"}},
		EffectiveAction:   capture.ActionBlock,
	})
	if len(sink.events) != 1 {
		t.Fatalf("events = %d, want 1", len(sink.events))
	}
	event := sink.events[0]
	if event.EndpointID != "endpoint-1" || event.Decision.Verdict != VerdictBlock {
		t.Fatalf("unexpected event: %+v", event)
	}
	if event.Decision.Attribution.Provider != "Gemini" {
		t.Fatalf("provider = %q", event.Decision.Attribution.Provider)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "sensitive-body") || strings.Contains(string(encoded), "matched-secret") {
		t.Fatalf("raw content leaked into event: %s", encoded)
	}
}

func TestMediationObserverRedactsExportedConversation(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "forward", Transport: "https", SessionID: "session-1", RequestID: "request-1",
		Request:           capture.CaptureRequest{Method: "POST", URL: "https://generativelanguage.googleapis.com/v1/models"},
		RawFindings:       []capture.Finding{{Kind: capture.KindDLP, MatchText: "matched-secret"}},
		EffectiveFindings: []capture.Finding{{Kind: capture.KindDLP, MatchText: "matched-secret"}},
		EffectiveAction:   capture.ActionBlock, ScannerInput: "prefix matched-secret suffix",
	})
	if len(sink.events) != 1 {
		t.Fatalf("events = %d, want 1", len(sink.events))
	}
	event := sink.events[0]
	if event.Decision.Verdict != VerdictAllow {
		t.Fatalf("observe verdict = %q", event.Decision.Verdict)
	}
	if strings.Contains(event.RedactedText, "matched-secret") || !strings.Contains(event.RedactedText, "ATLAS_REDACTED") {
		t.Fatalf("conversation redaction failed: %q", event.RedactedText)
	}
}
