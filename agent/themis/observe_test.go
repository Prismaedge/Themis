// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
)

func TestObserveOnlyDoesNotBlockOrRedact(t *testing.T) {
	engine := testEngine(t, Options{Mode: "audit"})
	const source = "credential: AKIAABCDEFGHIJKLMNOP"
	decision, err := engine.Inspect(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Host: "generativelanguage.googleapis.com", Text: source})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Verdict != VerdictAllow {
		t.Fatalf("verdict = %q, want allow; findings=%+v", decision.Verdict, decision.Findings)
	}
	if decision.RedactedText != source {
		t.Fatal("observe-only flow was modified")
	}
	if len(decision.Findings) == 0 {
		t.Fatal("expected observed findings")
	}
	for _, finding := range decision.Findings {
		if finding.Action != "observe" {
			t.Fatalf("finding action = %q, want observe", finding.Action)
		}
	}
}
