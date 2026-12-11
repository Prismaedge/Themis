// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
)

func TestHuggingFaceQwen3DisablesThinkingForStructuredClassification(t *testing.T) {
	model, received := semanticFixture(t, map[string]any{
		"label": "Summarize or analyze", "confidence": 0.9, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "rationale_code": "task_clear",
	})
	model.Model = "hf.co/Qwen/Qwen3-8B-GGUF:Q4_K_M"
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "test"}, Attribution{}); err != nil {
		t.Fatal(err)
	}
	if think, exists := (*received)["think"]; !exists || think != false {
		t.Fatalf("Hugging Face Qwen3 thinking control = %#v, present=%v", think, exists)
	}
}

func TestQwen3ModelNameDetection(t *testing.T) {
	for _, name := range []string{"qwen3:8b", "hf.co/Qwen/Qwen3-8B-GGUF:Q4_K_M", "Qwen/Qwen3-8B-GGUF:Q5_K_M"} {
		if !isQwen3Model(name) {
			t.Fatalf("Qwen3 model was not recognized: %s", name)
		}
	}
	if isQwen3Model("qwen2.5:3b-instruct-q4_K_M") {
		t.Fatal("Qwen2.5 model was incorrectly recognized as Qwen3")
	}
}
