// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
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
	if strings.Contains(event.RedactedText, "matched-secret") || !strings.Contains(event.RedactedText, "THEMIS_REDACTED") {
		t.Fatalf("conversation redaction failed: %q", event.RedactedText)
	}
}

func TestMediationObserverDeduplicatesCaptureSurfaces(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	record := &capture.DLPVerdictRecord{Subsurface: "forward", RequestID: "request-1", ScannerInput: "same-content", Request: capture.CaptureRequest{URL: "https://generativelanguage.googleapis.com/v1/models"}}
	observer.ObserveDLPVerdict(context.Background(), record)
	observer.ObserveDLPVerdict(context.Background(), record)
	if len(sink.events) != 1 {
		t.Fatalf("events = %d, want 1", len(sink.events))
	}
}

func TestMediationObserverSkipsAnalyzerForUnclassifiedTraffic(t *testing.T) {
	calls := 0
	analyzer := analyzerFunc(func(context.Context, Flow, Attribution) (Analysis, error) { calls++; return Analysis{}, nil })
	sink := &memorySink{}
	engine := testEngine(t, Options{Analyzers: []Analyzer{analyzer}, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		RequestID: "request-1", ScannerInput: "ordinary content",
		Request: capture.CaptureRequest{URL: "https://example.com/data"},
	})
	if calls != 0 {
		t.Fatalf("analyzer calls = %d, want 0", calls)
	}
}
