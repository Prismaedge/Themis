// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func configuredGuardrailFixture(t *testing.T) (*guardrailService, *httptest.Server) {
	t.Helper()
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		content := `{"label":"Security or compliance validation","confidence":0.86,"abstain":false,"instruction_boundary_risk":"none","goal_drift_risk":"none","phishing_risk":"none","sensitive_categories":[],"sensitivity":"none","data_movement":"none","possible_leakage":false,"rationale_code":"task_clear"}`
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": content}, "done": true})
	}))
	t.Cleanup(model.Close)
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	service := &guardrailService{
		engine: engine, semantic: &themis.SemanticModel{Endpoint: model.URL, Model: "test-model-v1", Client: model.Client()},
		semanticSlots: make(chan struct{}, 1),
	}
	server := httptest.NewServer(http.HandlerFunc(service.evaluate))
	t.Cleanup(server.Close)
	return service, server
}

func TestConfiguredGuardrailReturnsShadowIntentThroughAdapter(t *testing.T) {
	_, server := configuredGuardrailFixture(t)
	analyzer := &themis.GuardrailAnalyzer{URL: server.URL}
	analysis, err := analyzer.Analyze(context.Background(), themis.Flow{
		Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, Host: "gemini.google.com", Text: "redacted test",
	}, themis.Attribution{Provider: "Gemini"})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Intent == nil || analysis.Intent.Label != "Security or compliance validation" || analysis.Intent.Confidence != 0.86 || analysis.Intent.Abstained || analysis.Intent.ModelVersion != "test-model-v1" {
		t.Fatalf("semantic adapter intent = %+v", analysis.Intent)
	}
}

func TestConfiguredGuardrailBusySlotSkipsWithoutFabricatingIntent(t *testing.T) {
	service, _ := configuredGuardrailFixture(t)
	service.semanticSlots <- struct{}{}
	request := httptest.NewRequest(http.MethodPost, "/evaluate", bytes.NewBufferString(`{"transport":"http","direction":"outbound","host":"gemini.google.com","text":"redacted","evaluation_mode":"shadow"}`))
	response := httptest.NewRecorder()
	service.evaluate(response, request)
	if response.Code != http.StatusOK || service.busy.Load() != 1 {
		t.Fatalf("busy response = %d, counters = %d", response.Code, service.busy.Load())
	}
	var result struct {
		Status string                  `json:"status"`
		Intent *themis.IntentAssessment `json:"intent"`
		Action string                  `json:"action"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "semantic_busy" || result.Intent != nil || result.Action != "observe" {
		t.Fatalf("busy evaluation = %+v", result)
	}
}
