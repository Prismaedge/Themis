// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
)

func TestQwen3DisablesThinkingForStructuredClassification(t *testing.T) {
	model, received := semanticFixture(t, map[string]any{
		"label": "Summarize or analyze", "confidence": 0.9, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "rationale_code": "task_clear",
	})
	model.Model = "qwen3:8b"
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "test"}, Attribution{}); err != nil {
		t.Fatal(err)
	}
	if think, exists := (*received)["think"]; !exists || think != false {
		t.Fatalf("Qwen3 thinking control = %#v, present=%v", think, exists)
	}
}

func TestOtherModelsDoNotReceiveQwen3ThinkingOverride(t *testing.T) {
	model, received := semanticFixture(t, map[string]any{
		"label": "Summarize or analyze", "confidence": 0.9, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "rationale_code": "task_clear",
	})
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "test"}, Attribution{}); err != nil {
		t.Fatal(err)
	}
	if _, exists := (*received)["think"]; exists {
		t.Fatal("non-Qwen3 model received a Qwen3-specific thinking override")
	}
}

func TestSecurityRiskSurvivesIntentAbstention(t *testing.T) {
	model, _ := semanticFixture(t, map[string]any{
		"label": "Other or unclear", "confidence": 0.9, "abstain": true,
		"instruction_boundary_risk": "confirmed", "goal_drift_risk": "none", "rationale_code": "possible_instruction_override",
	})
	analysis, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "untrusted content"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Intent == nil || !analysis.Intent.Abstained {
		t.Fatalf("intent = %+v", analysis.Intent)
	}
	if len(analysis.Findings) != 1 || analysis.Findings[0].Kind != "unsafe_prompt" || analysis.Findings[0].Action != "observe" {
		t.Fatalf("security findings = %+v", analysis.Findings)
	}
}
