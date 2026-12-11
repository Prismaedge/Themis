// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGuardrailAdapterPreservesContextAndConstrainsInference(t *testing.T) {
	type request struct {
		Host             string            `json:"host"`
		ToolMethod       string            `json:"tool_method"`
		Attribution      Attribution       `json:"attribution"`
		EvidenceFindings []Finding         `json:"evidence_findings"`
		PolicyHash       string            `json:"policy_hash"`
		EvaluationMode   string            `json:"evaluation_mode"`
		Intent           *IntentAssessment `json:"intent"`
	}
	requests := make(chan request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input request
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		requests <- input
		_ = json.NewEncoder(w).Encode(map[string]any{
			"action": "observe",
			"findings": []map[string]any{{
				"source": "pipelock", "kind": "prompt_injection", "severity": "high",
				"attack_mappings": []map[string]any{{"framework": "mitre_attack", "technique_id": "T1059", "technique_name": "untrusted", "mapping_origin": "pipelock_scanner_map"}},
			}},
			"intent": map[string]any{"label": "Review sensitive flow", "origin": "inferred", "confidence": 0.82, "model_version": "test-model-v1"},
		})
	}))
	defer server.Close()
	analyzer := &GuardrailAnalyzer{URL: server.URL}
	analysis, err := analyzer.Analyze(context.Background(), Flow{
		Transport: TransportMCP, Direction: DirectionOutbound, Host: "mcp.example", Text: "redacted",
		ToolMethod: "tools/call", EvidenceFindings: []Finding{{Source: "pipelock", Kind: "secret_or_dlp"}}, PolicyHash: "policy-v1",
	}, Attribution{Provider: "MCP Service", ServiceName: "records"})
	if err != nil {
		t.Fatal(err)
	}
	input := <-requests
	if input.Host != "mcp.example" || input.ToolMethod != "tools/call" || input.Attribution.ServiceName != "records" || len(input.EvidenceFindings) != 1 || input.PolicyHash != "policy-v1" || input.EvaluationMode != "shadow" {
		t.Fatalf("guardrail request = %+v", input)
	}
	if analysis.Intent == nil || analysis.Intent.Origin != "inferred" || analysis.Intent.Confidence != 0.82 || analysis.Intent.Basis != "model_assessment" {
		t.Fatalf("intent = %+v", analysis.Intent)
	}
	if len(analysis.Findings) != 1 || analysis.Findings[0].Source != "ai_guardrail" || len(analysis.Findings[0].AttackMappings) != 1 {
		t.Fatalf("findings = %+v", analysis.Findings)
	}
	mapping := analysis.Findings[0].AttackMappings[0]
	if mapping.MappingOrigin != "guardrail_inferred" || mapping.TechniqueName != "" {
		t.Fatalf("untrusted mapping provenance survived: %+v", mapping)
	}
}

func TestGuardrailAdapterRejectsDeclaredModelIntent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"action": "observe", "intent": map[string]any{"label": "Authorized", "origin": "declared", "confidence": 1}})
	}))
	defer server.Close()
	analyzer := &GuardrailAnalyzer{URL: server.URL}
	if _, err := analyzer.Analyze(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "redacted"}, Attribution{}); err == nil {
		t.Fatal("external model declared user intent without evidence")
	}
}
