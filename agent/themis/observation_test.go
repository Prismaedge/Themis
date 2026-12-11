// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestRepeatedObservationsCoalesceWithoutSuppressingBlocks(t *testing.T) {
	var events []Event
	engine, err := NewEngine(Options{Mode: "audit", Sinks: []EvidenceSink{EvidenceSinkFunc(func(_ context.Context, event Event) error {
		events = append(events, event)
		return nil
	})}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	observer := &MediationObserver{Engine: engine, GatewayMode: true, ObservationInterval: time.Hour}
	emit := func(id, action string) {
		observer.ObserveURLVerdict(t.Context(), &capture.URLVerdictRecord{Subsurface: "connect", Transport: "connect", SessionID: "10.128.1.100", RequestID: id, Request: capture.CaptureRequest{URL: "https://10.128.1.10/"}, EffectiveAction: action, EffectiveFindings: []capture.Finding{{Kind: capture.KindURL, Severity: "high", Action: "warn", PatternName: "ssrf"}}})
	}
	emit("first", "warn")
	emit("duplicate", "warn")
	if len(events) != 1 {
		t.Fatalf("repeated observation was not coalesced: %d", len(events))
	}
	emit("block", capture.ActionBlock)
	if len(events) != 2 {
		t.Fatalf("blocked finding was suppressed: %d", len(events))
	}
}
