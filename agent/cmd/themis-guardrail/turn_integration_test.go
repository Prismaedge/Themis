// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestCompletedTurnTraversesGuardrailToModel(t *testing.T) {
	evidenceRequests := make(chan map[string]any, 1)
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		evidenceRequests <- request
		content := `{"label":"Security or compliance validation","confidence":0.9,"abstain":false,"instruction_boundary_risk":"none","goal_drift_risk":"none","phishing_risk":"none","sensitive_categories":[],"sensitivity":"none","data_movement":"none","possible_leakage":false,"rationale_code":"task_clear"}`
		_ = json.NewEncoder(w).Encode(map[string]any{"message": map[string]string{"content": content}, "done": true})
	}))
	defer model.Close()
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	service := &guardrailService{engine: engine, semantic: &themis.SemanticModel{Endpoint: model.URL, Model: "test-model", Client: model.Client()}, semanticSlots: make(chan struct{}, 1)}
	server := httptest.NewServer(http.HandlerFunc(service.evaluate))
	defer server.Close()
	analyzer := &themis.GuardrailAnalyzer{URL: server.URL}
	analysis, err := analyzer.Analyze(context.Background(), themis.Flow{
		Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, Host: "gemini.google.com", Text: "Benchmark task",
		Turn: &themis.ConversationTurn{OutboundText: "Benchmark task", InboundText: "Latest cumulative response", Complete: true, OutboundEvents: 1, InboundEvents: 20},
	}, themis.Attribution{Provider: "Gemini"})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Intent == nil || analysis.Intent.Label != "Security or compliance validation" || analysis.Intent.EvaluatedAt.IsZero() {
		t.Fatalf("intent = %+v", analysis.Intent)
	}
	request := <-evidenceRequests
	messages := request["messages"].([]any)
	user := messages[1].(map[string]any)
	var evidence map[string]any
	if err := json.Unmarshal([]byte(user["content"].(string)), &evidence); err != nil {
		t.Fatal(err)
	}
	turn := evidence["conversation_turn"].(map[string]any)
	if turn["outbound_text"] != "Benchmark task" || turn["inbound_text"] != "Latest cumulative response" || turn["complete"] != true || turn["inbound_events"] != float64(20) {
		t.Fatalf("model turn evidence = %+v", turn)
	}
	if _, exists := evidence["redacted_content"]; exists {
		t.Fatal("partial single-message content was sent alongside the completed turn")
	}
}
