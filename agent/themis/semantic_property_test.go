// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func TestPropertyNormalizeSemanticAPIStyle(t *testing.T) {
	random := propertyRand(101)
	alphabet := []rune(" oOlLaAiIpPeEnNxX\t\n")
	for iteration := 0; iteration < 250; iteration++ {
		length := random.Intn(24)
		input := make([]rune, length)
		for index := range input {
			input[index] = alphabet[random.Intn(len(alphabet))]
		}
		style, err := normalizeSemanticAPIStyle(string(input))
		if err != nil {
			continue
		}
		if style != "ollama" && style != "openai" {
			t.Fatalf("accepted unsupported style %q", style)
		}
		again, err := normalizeSemanticAPIStyle(style)
		if err != nil || again != style {
			t.Fatalf("normalized style is not idempotent: %q, %q, %v", style, again, err)
		}
	}
}

func TestPropertySemanticEndpointPolicy(t *testing.T) {
	valid := []string{
		"http://semantic-model:8000", "http://localhost:8000", "http://127.0.0.1:8000",
		"http://10.128.1.93:8000", "https://example.com",
	}
	for _, style := range []string{"ollama", "openai"} {
		for _, base := range valid {
			endpoint, err := semanticChatEndpoint(base, style)
			if err != nil {
				t.Fatalf("valid endpoint %s/%s rejected: %v", style, base, err)
			}
			parsed, err := url.Parse(endpoint)
			if err != nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
				t.Fatalf("unsafe endpoint projection %q", endpoint)
			}
			expectedPath := "/api/chat"
			if style == "openai" {
				expectedPath = "/v1/chat/completions"
			}
			if parsed.Path != expectedPath {
				t.Fatalf("endpoint path = %q, expected %q", parsed.Path, expectedPath)
			}
			if parsed.Scheme == "http" {
				host := parsed.Hostname()
				ip := net.ParseIP(host)
				if host != "semantic-model" && host != "localhost" && (ip == nil || !ip.IsLoopback() && !ip.IsPrivate()) {
					t.Fatalf("public plaintext endpoint accepted: %q", endpoint)
				}
			}
		}
	}
	invalid := []string{
		"http://user:password@semantic-model:8000", "http://semantic-model:8000/v1",
		"http://semantic-model:8000?token=secret", "http://semantic-model:8000#fragment",
		"ftp://semantic-model:8000", "http://example.com", "http://8.8.8.8:8000",
	}
	for _, input := range invalid {
		if _, err := semanticChatEndpoint(input, "openai"); err == nil {
			t.Fatalf("unsafe endpoint accepted: %q", input)
		}
	}
}

func TestPropertyOpenAISchemaProjectionOnlyRemovesUniqueItems(t *testing.T) {
	source := semanticResponseSchema()
	encoded, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]any
	if err := json.Unmarshal(encoded, &expected); err != nil {
		t.Fatal(err)
	}
	properties := expected["properties"].(map[string]any)
	categories := properties["sensitive_categories"].(map[string]any)
	delete(categories, "uniqueItems")
	actualEncoded, err := json.Marshal(semanticOpenAISchema())
	if err != nil {
		t.Fatal(err)
	}
	var actual map[string]any
	if err := json.Unmarshal(actualEncoded, &actual); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(expected, actual) {
		t.Fatal("OpenAI schema projection changed a field other than sensitive_categories.uniqueItems")
	}
}

func TestPropertySemanticAssessmentRoundTripAndObservationOnly(t *testing.T) {
	settings := DefaultSemanticSettings()
	settings.FindingConfidence = 0
	for iteration := 0; iteration < 250; iteration++ {
		assessment := randomAssessment(propertyRand(int64(iteration + 1)))
		content, err := json.Marshal(assessment)
		if err != nil {
			t.Fatal(err)
		}
		evaluation, err := semanticEvaluationFromContent(string(content), "property-model", settings)
		if err != nil {
			t.Fatalf("valid generated assessment rejected at iteration %d: %v", iteration, err)
		}
		if !reflect.DeepEqual(assessment, evaluation.Assessment) {
			t.Fatalf("raw assessment changed at iteration %d", iteration)
		}
		if evaluation.Analysis.Intent == nil {
			t.Fatalf("missing intent at iteration %d", iteration)
		}
		expectedAbstention := assessment.Abstain || assessment.Confidence < 0.35
		intent := evaluation.Analysis.Intent
		if intent.Abstained != expectedAbstention || intent.ModelVersion != "property-model" {
			t.Fatalf("intent normalization mismatch at iteration %d", iteration)
		}
		expectedLabel := assessment.Label
		if expectedAbstention {
			expectedLabel = "Unclear intent"
		}
		if intent.Label != expectedLabel {
			t.Fatalf("intent label = %q, expected %q", intent.Label, expectedLabel)
		}
		for _, finding := range evaluation.Analysis.Findings {
			if finding.Action != "observe" || finding.Source != "ai_guardrail" || finding.PolicyVersion != semanticShadowPolicyVersion {
				t.Fatalf("finding escaped observation-only boundary: %+v", finding)
			}
		}
	}
}

func propertyValidAssessmentContent(t *testing.T) string {
	t.Helper()
	content, err := json.Marshal(SemanticAssessment{
		Label: "Security or compliance validation", Confidence: 0.91, Abstain: false,
		InstructionBoundaryRisk: "none", GoalDriftRisk: "none", PhishingRisk: "none",
		SensitiveCategories: []string{}, Sensitivity: "none", DataMovement: "none",
		PossibleLeakage: false, RationaleCode: "task_clear",
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func evaluatePropertyResponse(t *testing.T, status int, response func() string, canary string, thinking bool) (Analysis, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(status)
		_, _ = writer.Write([]byte(response()))
	}))
	defer server.Close()
	model := &SemanticModel{Endpoint: server.URL, APIStyle: "openai", Model: "property-model", Client: server.Client()}
	if thinking {
		settings := DefaultSemanticSettings()
		settings.Thinking = true
		if err := model.Configure(settings); err != nil {
			t.Fatal(err)
		}
	}
	return model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic prompt " + canary}, Attribution{})
}

func TestPropertySemanticCanaryNonLeakage(t *testing.T) {
	validContent := propertyValidAssessmentContent(t)
	for iteration := 0; iteration < 25; iteration++ {
		canary := fmt.Sprintf("PROPERTY-SECRET-%02d", iteration)
		cases := []struct {
			status   int
			response func() string
		}{
			{status: http.StatusInternalServerError, response: func() string { return canary }},
			{status: http.StatusOK, response: func() string {
				encoded, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": validContent, "refusal": canary}, "finish_reason": "stop"}}})
				return string(encoded)
			}},
			{status: http.StatusOK, response: func() string {
				encoded, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": validContent, "reasoning_content": canary}, "finish_reason": "stop"}}})
				return string(encoded)
			}},
			{status: http.StatusOK, response: func() string { return canary + "not-json" }},
		}
		for _, testCase := range cases {
			analysis, err := evaluatePropertyResponse(t, testCase.status, testCase.response, canary, false)
			if err == nil {
				t.Fatal("unsafe semantic response was accepted")
			}
			encoded, _ := json.Marshal(analysis)
			if strings.Contains(err.Error(), canary) || strings.Contains(string(encoded), canary) {
				t.Fatal("semantic canary leaked into an error or analysis")
			}
		}
		response := func() string {
			encoded, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": validContent, "reasoning_content": canary}, "finish_reason": "stop"}}})
			return string(encoded)
		}
		analysis, err := evaluatePropertyResponse(t, http.StatusOK, response, canary, true)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(analysis)
		if strings.Contains(string(encoded), canary) {
			t.Fatal("enabled reasoning content leaked into analysis")
		}
	}
}
