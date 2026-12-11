// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestAsyncEvidenceSinkShedsOnlyDiscoveryMetadata(t *testing.T) {
	sink := &AsyncEvidenceSink{queue: make(chan Event, 1), done: make(chan struct{})}
	var dropped []string
	sink.dropped = func(event Event) { dropped = append(dropped, event.EventID) }
	metadata := Event{EventID: "discovery", Decision: Decision{Verdict: VerdictAllow}}
	if err := sink.Record(context.Background(), metadata); err != nil {
		t.Fatal(err)
	}
	metadata.EventID = "duplicate-discovery"
	if err := sink.Record(context.Background(), metadata); err != nil {
		t.Fatalf("discovery metadata should be shed without an error: %v", err)
	}
	important := Event{EventID: "conversation", RedactedText: "redacted", Decision: Decision{Verdict: VerdictAllow}}
	if err := sink.Record(context.Background(), important); err == nil {
		t.Fatal("conversation evidence was silently dropped")
	}
	if len(dropped) != 2 || dropped[0] != "duplicate-discovery" || dropped[1] != "conversation" {
		t.Fatalf("unexpected drop records: %#v", dropped)
	}
}

func TestMediationObserverSamplesDiscoveryButNotFindings(t *testing.T) {
	var events []Event
	var connections int
	engine, err := NewEngine(Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{EvidenceSinkFunc(func(_ context.Context, event Event) error {
		events = append(events, event)
		return nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	observer := &MediationObserver{Engine: engine, GatewayMode: true, MetadataInterval: time.Hour, OnConnection: func(ConnectionRecord) { connections++ }}
	for _, id := range []string{"one", "two"} {
		observer.ObserveURLVerdict(t.Context(), &capture.URLVerdictRecord{Subsurface: "connect", Transport: "connect", SessionID: "10.128.1.194", RequestID: id, Request: capture.CaptureRequest{URL: "https://gemini.google.com/"}})
	}
	if len(events) != 1 {
		t.Fatalf("discovery metadata was not sampled: %d events", len(events))
	}
	if connections != 2 {
		t.Fatalf("connection logs were incorrectly sampled: %d", connections)
	}
	observer.ObserveURLVerdict(t.Context(), &capture.URLVerdictRecord{Subsurface: "connect", Transport: "connect", SessionID: "10.128.1.194", RequestID: "finding", Request: capture.CaptureRequest{URL: "https://gemini.google.com/"}, EffectiveFindings: []capture.Finding{{Kind: capture.KindInjection, Severity: "high", Action: "warn"}}})
	if len(events) != 2 {
		t.Fatalf("security finding was sampled: %d events", len(events))
	}
}
