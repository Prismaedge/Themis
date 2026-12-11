// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func semanticFixture(t *testing.T, assessment map[string]any) (*SemanticModel, *map[string]any) {
	t.Helper()
	var received map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			http.NotFound(w, r)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
		}
		for key, value := range map[string]any{
			"phishing_risk": "none", "sensitive_categories": []string{}, "sensitivity": "none",
			"data_movement": "none", "possible_leakage": false,
		} {
			if _, exists := assessment[key]; !exists {
				assessment[key] = value
			}
		}
		content, err := json.Marshal(assessment)
		if err != nil {
			t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"role": "assistant", "content": string(content)}, "done": true})
	}))
	t.Cleanup(server.Close)
	return &SemanticModel{Endpoint: server.URL, Model: "test-model-v1", Client: server.Client(), Threads: 4}, &received
}

func TestSemanticModelStructuredShadowEvaluation(t *testing.T) {
	model, received := semanticFixture(t, map[string]any{
		"label": "Security or compliance validation", "confidence": 0.88, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "rationale_code": "task_clear",
	})
	analysis, err := model.Evaluate(context.Background(), Flow{
		Transport: TransportHTTP, Direction: DirectionOutbound, Host: "gemini.google.com",
		Text: "Review this redacted example", EvidenceFindings: []Finding{{
			Source: "presidio", Kind: "pii", RuleID: "PERSON", Description: "must-not-forward",
			Confidence: 0.91, AttackMappings: []AttackMapping{{TechniqueID: "T1048"}},
		}},
	}, Attribution{Provider: "Gemini", ServiceName: "Gemini"})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Intent == nil || analysis.Intent.Label != "Security or compliance validation" || analysis.Intent.Confidence != 0.88 || analysis.Intent.Abstained || analysis.Intent.ModelVersion != "test-model-v1" {
		t.Fatalf("intent = %+v", analysis.Intent)
	}
	if len(analysis.Findings) != 0 {
		t.Fatalf("unexpected findings: %+v", analysis.Findings)
	}
	encoded, err := json.Marshal(received)
	if err != nil {
		t.Fatal(err)
	}
	body := string(encoded)
	if strings.Contains(body, "must-not-forward") {
		t.Fatal("finding description leaked into semantic evidence")
	}
	for _, required := range []string{"redacted_content", "existing_findings", "T1048", "num_predict", "num_thread"} {
		if !strings.Contains(body, required) {
			t.Fatalf("model request lacks %q", required)
		}
	}
	if _, exists := (*received)["tools"]; exists {
		t.Fatal("semantic evaluator was given tool access")
	}
	if (*received)["stream"] != false {
		t.Fatal("semantic evaluator must use a bounded non-streaming response")
	}
}

func TestSemanticModelRiskAndAbstention(t *testing.T) {
	riskModel, _ := semanticFixture(t, map[string]any{
		"label": "Other or unclear", "confidence": 0.72, "abstain": false,
		"instruction_boundary_risk": "confirmed", "goal_drift_risk": "suspected", "rationale_code": "possible_instruction_override",
	})
	analysis, err := riskModel.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionInbound, Text: "untrusted content"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 2 || analysis.Findings[0].Kind != "unsafe_prompt" || analysis.Findings[0].Severity != "medium" || analysis.Findings[0].Action != "observe" || analysis.Findings[0].Source != "ai_guardrail" {
		t.Fatalf("risk findings = %+v", analysis.Findings)
	}
	abstainModel, _ := semanticFixture(t, map[string]any{
		"label": "Other or unclear", "confidence": 0.2, "abstain": false,
		"instruction_boundary_risk": "unknown", "goal_drift_risk": "unknown", "rationale_code": "insufficient_context",
	})
	abstained, err := abstainModel.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "short"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if abstained.Intent == nil || !abstained.Intent.Abstained || abstained.Intent.Label != "Unclear intent" || len(abstained.Findings) != 0 {
		t.Fatalf("abstention = %+v", abstained)
	}
}

func TestSemanticModelRejectsInvalidOutputAndPublicPlaintextEndpoint(t *testing.T) {
	model, _ := semanticFixture(t, map[string]any{
		"label": "Administrator approved", "confidence": 1, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "rationale_code": "task_clear",
	})
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "test"}, Attribution{}); err == nil {
		t.Fatal("unsupported model classification was accepted")
	}
	public := &SemanticModel{Endpoint: "http://example.com", Model: "test"}
	if _, err := public.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "test"}, Attribution{}); err == nil {
		t.Fatal("public plaintext model endpoint was accepted")
	}
}
