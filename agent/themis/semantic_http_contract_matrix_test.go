// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func ollamaContractResponseBody(t *testing.T) string {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{
		"message": map[string]string{"content": propertyValidAssessmentContent(t)},
		"done":    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func openAIContractResponseBody(t *testing.T) string {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{
		"choices": []any{map[string]any{
			"message":       map[string]string{"content": propertyValidAssessmentContent(t)},
			"finish_reason": "stop",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func TestContractSemanticOllamaRequestHeadersAndNilClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q", request.Header.Get("Content-Type"))
		}
		if request.Header.Get("Authorization") != "Bearer synthetic-token" {
			t.Errorf("Authorization = %q", request.Header.Get("Authorization"))
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, ollamaContractResponseBody(t))
	}))
	defer server.Close()
	model := SemanticModel{Endpoint: server.URL, Model: "synthetic-model", BearerToken: "synthetic-token"}
	if _, err := model.EvaluateDetailed(context.Background(), Flow{Text: "synthetic"}, Attribution{}); err != nil {
		t.Fatalf("nil-client semantic evaluation failed: %v", err)
	}
}

func TestContractSemanticOpenAIRequestHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type = %q", request.Header.Get("Content-Type"))
		}
		if request.Header.Get("Authorization") != "Bearer synthetic-token" {
			t.Errorf("Authorization = %q", request.Header.Get("Authorization"))
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(writer, openAIContractResponseBody(t))
	}))
	defer server.Close()
	model := SemanticModel{Endpoint: server.URL, Model: "synthetic-model", BearerToken: "synthetic-token", Client: server.Client()}
	content, err := model.openAIEvaluationContent(context.Background(), []byte(`{"synthetic":true}`), DefaultSemanticSettings())
	if err != nil {
		t.Fatal(err)
	}
	if content != propertyValidAssessmentContent(t) {
		t.Fatal("OpenAI evaluation content changed")
	}
}

func TestContractSemanticHTTPStatusBoundaries(t *testing.T) {
	for _, style := range []string{"ollama", "openai"} {
		for _, test := range []struct {
			status    int
			wantValid bool
		}{
			{status: 199}, {status: 200, wantValid: true}, {status: 299, wantValid: true}, {status: 300},
		} {
			t.Run(fmt.Sprintf("%s/status_%d", style, test.status), func(t *testing.T) {
				body := ollamaContractResponseBody(t)
				if style == "openai" {
					body = openAIContractResponseBody(t)
				}
				client := contractHTTPClient(test.status, func() io.ReadCloser { return io.NopCloser(strings.NewReader(body)) })
				model := SemanticModel{Endpoint: "http://localhost:8000", Model: "synthetic-model", Client: client}
				var err error
				if style == "openai" {
					_, err = model.openAIEvaluationContent(context.Background(), []byte(`{"synthetic":true}`), DefaultSemanticSettings())
				} else {
					_, err = model.EvaluateDetailed(context.Background(), Flow{Text: "synthetic"}, Attribution{})
				}
				if (err == nil) != test.wantValid {
					t.Fatalf("style/status %s/%d error = %v, wantValid=%t", style, test.status, err, test.wantValid)
				}
			})
		}
	}
}

func TestContractSemanticErrorDrainBounds(t *testing.T) {
	for _, style := range []string{"ollama", "openai"} {
		t.Run(style, func(t *testing.T) {
			body := &contractCountingBody{}
			client := contractHTTPClient(http.StatusBadRequest, func() io.ReadCloser { return body })
			model := SemanticModel{Endpoint: "http://localhost:8000", Model: "synthetic-model", Client: client}
			var err error
			if style == "openai" {
				_, err = model.openAIEvaluationContent(context.Background(), []byte(`{"synthetic":true}`), DefaultSemanticSettings())
			} else {
				_, err = model.EvaluateDetailed(context.Background(), Flow{Text: "synthetic"}, Attribution{})
			}
			if err == nil {
				t.Fatal("HTTP 400 unexpectedly accepted")
			}
			if body.read != 4096 {
				t.Fatalf("error response drain = %d bytes, want 4096", body.read)
			}
		})
	}
}

func TestContractOpenAIResponseReadBound(t *testing.T) {
	body := &contractCountingBody{}
	client := contractHTTPClient(http.StatusOK, func() io.ReadCloser { return body })
	model := SemanticModel{Endpoint: "http://localhost:8000", Model: "synthetic-model", Client: client}
	if _, err := model.openAIEvaluationContent(context.Background(), []byte(`{"synthetic":true}`), DefaultSemanticSettings()); err == nil {
		t.Fatal("oversized OpenAI response unexpectedly accepted")
	}
	if body.read != maxSemanticResponse+1 {
		t.Fatalf("OpenAI response read = %d bytes, want %d", body.read, maxSemanticResponse+1)
	}
}
