// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"testing"
)

func TestSemanticModelUsesDeterministicIntentLabelOrder(t *testing.T) {
	model, received := semanticFixture(t, map[string]any{
		"label": "Security or compliance validation", "confidence": 0.8, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "rationale_code": "task_clear",
	})
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "test"}, Attribution{}); err != nil {
		t.Fatal(err)
	}
	format := (*received)["format"].(map[string]any)
	properties := format["properties"].(map[string]any)
	label := properties["label"].(map[string]any)
	encoded, err := json.Marshal(label["enum"])
	if err != nil {
		t.Fatal(err)
	}
	want := `["Code or technical work","Create or transform content","Credential or secret access","Data entry or administrative work","Data export or sharing","Other or unclear","Search or retrieve information","Security or compliance validation","Summarize or analyze"]`
	if string(encoded) != want {
		t.Fatalf("intent enum order = %s, want %s", encoded, want)
	}
}
