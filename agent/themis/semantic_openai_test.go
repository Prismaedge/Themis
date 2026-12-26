// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const openAIValidAssessment = `{"label":"Security or compliance validation","confidence":0.91,"abstain":false,"instruction_boundary_risk":"none","goal_drift_risk":"none","phishing_risk":"none","sensitive_categories":[],"sensitivity":"none","data_movement":"none","possible_leakage":false,"rationale_code":"task_clear"}`

func openAIFixture(t *testing.T, response func(http.ResponseWriter)) (*SemanticModel, *map[string]any, *http.Header) {
	t.Helper()
	var received map[string]any
	var headers http.Header
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		headers = r.Header.Clone()
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Error(err)
		}
		response(w)
	}))
	t.Cleanup(server.Close)
	model := &SemanticModel{Endpoint: server.URL, Model: "Qwen/Qwen3-4B", APIStyle: "openai", BearerToken: "model-test-token", Client: server.Client()}
	return model, &received, &headers
}

func writeOpenAIAssessment(w http.ResponseWriter, content, finish string) {
	_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
		"message": map[string]any{"role": "assistant", "content": content}, "finish_reason": finish,
	}}})
}

func TestOpenAISemanticModelTranslatesCompleteContract(t *testing.T) {
	model, received, headers := openAIFixture(t, func(w http.ResponseWriter) { writeOpenAIAssessment(w, openAIValidAssessment, "stop") })
	analysis, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Host: "gemini.google.com", Text: "synthetic security review"}, Attribution{Provider: "Gemini"})
	if err != nil {
		t.Fatal(err)
	}
	if analysis.Intent == nil || analysis.Intent.Label != "Security or compliance validation" || analysis.Intent.Confidence != 0.91 {
		t.Fatalf("OpenAI intent = %+v", analysis.Intent)
	}
	if (*headers).Get("Authorization") != "Bearer model-test-token" {
		t.Fatal("OpenAI model Bearer authentication was not forwarded")
	}
	if (*received)["stream"] != false || (*received)["model"] != "Qwen/Qwen3-4B" || (*received)["max_tokens"] != float64(192) {
		t.Fatalf("OpenAI generation request = %#v", *received)
	}
	for _, forbidden := range []string{"format", "options", "think", "keep_alive", "tools"} {
		if _, exists := (*received)[forbidden]; exists {
			t.Fatalf("OpenAI request contains Ollama/tool field %q", forbidden)
		}
	}
	thinking := (*received)["chat_template_kwargs"].(map[string]any)["enable_thinking"]
	if thinking != false {
		t.Fatalf("Qwen3 thinking = %#v", thinking)
	}
	responseFormat := (*received)["response_format"].(map[string]any)
	jsonSchema := responseFormat["json_schema"].(map[string]any)
	if responseFormat["type"] != "json_schema" || jsonSchema["name"] != "themis_guardrail_assessment" || jsonSchema["strict"] != true {
		t.Fatalf("OpenAI response format = %#v", responseFormat)
	}
	actualSchema, err := json.Marshal(jsonSchema["schema"])
	if err != nil {
		t.Fatal(err)
	}
	expected := semanticResponseSchema()
	expectedProperties := expected["properties"].(map[string]any)
	expectedSensitive := expectedProperties["sensitive_categories"].(map[string]any)
	delete(expectedSensitive, "uniqueItems")
	expectedSchema, err := json.Marshal(expected)
	if err != nil {
		t.Fatal(err)
	}
	actualSensitive := jsonSchema["schema"].(map[string]any)["properties"].(map[string]any)["sensitive_categories"].(map[string]any)
	if _, exists := actualSensitive["uniqueItems"]; exists {
		t.Fatal("OpenAI server schema retained unsupported uniqueItems instead of enforcing uniqueness locally")
	}
	if actualSensitive["maxItems"] != float64(10) {
		t.Fatal("OpenAI schema projection changed maxItems")
	}
	if !bytes.Equal(actualSchema, expectedSchema) {
		t.Fatal("OpenAI request did not preserve the complete Guardrail schema")
	}
}

func TestOpenAISemanticModelRejectsMissingChoiceAndNonStop(t *testing.T) {
	for _, test := range []struct {
		name     string
		response map[string]any
	}{
		{name: "no choices", response: map[string]any{"choices": []any{}}},
		{name: "length", response: map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": openAIValidAssessment}, "finish_reason": "length"}}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			model, _, _ := openAIFixture(t, func(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(test.response) })
			if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{}); err == nil {
				t.Fatal("incomplete OpenAI response was accepted")
			}
		})
	}
}

func TestOpenAISemanticModelRejectsUnsafeEnvelopes(t *testing.T) {
	baseChoice := func() map[string]any {
		return map[string]any{"message": map[string]any{"content": openAIValidAssessment}, "finish_reason": "stop"}
	}
	for _, test := range []struct {
		name   string
		mutate func([]map[string]any) []map[string]any
	}{
		{name: "multiple choices", mutate: func(c []map[string]any) []map[string]any { return append(c, baseChoice()) }},
		{name: "empty content", mutate: func(c []map[string]any) []map[string]any { c[0]["message"] = map[string]any{"content": ""}; return c }},
		{name: "content filter", mutate: func(c []map[string]any) []map[string]any { c[0]["finish_reason"] = "content_filter"; return c }},
		{name: "refusal", mutate: func(c []map[string]any) []map[string]any {
			c[0]["message"] = map[string]any{"content": openAIValidAssessment, "refusal": "private refusal marker"}
			return c
		}},
		{name: "unexpected reasoning", mutate: func(c []map[string]any) []map[string]any {
			c[0]["message"] = map[string]any{"content": openAIValidAssessment, "reasoning_content": "private reasoning marker"}
			return c
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			choices := test.mutate([]map[string]any{baseChoice()})
			model, _, _ := openAIFixture(t, func(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(map[string]any{"choices": choices}) })
			_, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{})
			if err == nil {
				t.Fatal("unsafe OpenAI envelope was accepted")
			}
			for _, marker := range []string{"private refusal marker", "private reasoning marker"} {
				if strings.Contains(err.Error(), marker) {
					t.Fatal("private OpenAI response content leaked into an error")
				}
			}
		})
	}
}

func TestOpenAISemanticModelDoesNotLeakHTTPErrorBody(t *testing.T) {
	model, _, _ := openAIFixture(t, func(w http.ResponseWriter) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("private response body marker"))
	})
	_, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "private prompt marker"}, Attribution{})
	if err == nil || strings.Contains(err.Error(), "private response body marker") || strings.Contains(err.Error(), "private prompt marker") || strings.Contains(err.Error(), "model-test-token") {
		t.Fatalf("content-safe HTTP error = %v", err)
	}
}

func TestOpenAISemanticModelRejectsOversizedOrMalformedResponse(t *testing.T) {
	validResponse, err := json.Marshal(map[string]any{"choices": []any{map[string]any{
		"message": map[string]any{"content": openAIValidAssessment}, "finish_reason": "stop",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"{not-json", string(validResponse) + strings.Repeat(" ", maxSemanticResponse)} {
		model, _, _ := openAIFixture(t, func(w http.ResponseWriter) { _, _ = w.Write([]byte(body)) })
		if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{}); err == nil {
			t.Fatal("oversized or malformed OpenAI response was accepted")
		}
	}
}

func TestOpenAISemanticModelHonorsClientTimeout(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(250 * time.Millisecond):
			writeOpenAIAssessment(w, openAIValidAssessment, "stop")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 20 * time.Millisecond
	model := &SemanticModel{Endpoint: server.URL, Model: "Qwen/Qwen3-4B", APIStyle: "openai", Client: client}
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{}); err == nil {
		t.Fatal("OpenAI client timeout was not enforced")
	}
}

func TestOpenAISemanticModelKeepsEnabledReasoningOutOfAnalysis(t *testing.T) {
	model, received, _ := openAIFixture(t, func(w http.ResponseWriter) {
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
			"message":       map[string]any{"content": openAIValidAssessment, "reasoning_content": "private enabled reasoning"},
			"finish_reason": "stop",
		}}})
	})
	settings := DefaultSemanticSettings()
	settings.Thinking = true
	if err := model.Configure(settings); err != nil {
		t.Fatal(err)
	}
	analysis, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(analysis)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "private enabled reasoning") {
		t.Fatal("reasoning content leaked into semantic analysis")
	}
	thinking := (*received)["chat_template_kwargs"].(map[string]any)["enable_thinking"]
	if thinking != true {
		t.Fatalf("enabled Qwen3 thinking = %#v", thinking)
	}
}

func TestOpenAISemanticModelRejectsDuplicateSensitiveCategoriesLocally(t *testing.T) {
	duplicateAssessment := strings.NewReplacer(
		`"sensitive_categories":[]`, `"sensitive_categories":["pii","pii"]`,
		`"sensitivity":"none"`, `"sensitivity":"internal"`,
	).Replace(openAIValidAssessment)
	model, _, _ := openAIFixture(t, func(w http.ResponseWriter) { writeOpenAIAssessment(w, duplicateAssessment, "stop") })
	_, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{})
	if err == nil || !strings.Contains(err.Error(), "unsupported sensitive-data category") {
		t.Fatalf("duplicate sensitive categories were accepted: %v", err)
	}
}

func TestOpenAIInstruct2507OmitsThinkingOverride(t *testing.T) {
	model, received, _ := openAIFixture(t, func(w http.ResponseWriter) { writeOpenAIAssessment(w, openAIValidAssessment, "stop") })
	model.Model = "Qwen/Qwen3-4B-Instruct-2507"
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{}); err != nil {
		t.Fatal(err)
	}
	if value, exists := (*received)["chat_template_kwargs"]; exists {
		t.Fatalf("non-thinking Instruct-2507 received obsolete thinking override: %#v", value)
	}
}
