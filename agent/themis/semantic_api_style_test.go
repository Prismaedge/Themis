// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"strings"
	"testing"
)

func TestNormalizeSemanticAPIStyle(t *testing.T) {
	for input, expected := range map[string]string{"": "ollama", " oLlAmA ": "ollama", " OPENAI ": "openai"} {
		actual, err := normalizeSemanticAPIStyle(input)
		if err != nil || actual != expected {
			t.Fatalf("normalizeSemanticAPIStyle(%q) = %q, %v; expected %q", input, actual, err, expected)
		}
	}
	if _, err := normalizeSemanticAPIStyle("anthropic"); err == nil {
		t.Fatal("unsupported semantic API style was accepted")
	}
}

func TestSemanticChatEndpointByAPIStyle(t *testing.T) {
	for _, test := range []struct {
		style string
		base  string
		want  string
	}{
		{style: "ollama", base: "http://semantic-model:11434/", want: "http://semantic-model:11434/api/chat"},
		{style: "openai", base: "http://semantic-model:8000/", want: "http://semantic-model:8000/v1/chat/completions"},
	} {
		actual, err := semanticChatEndpoint(test.base, test.style)
		if err != nil || actual != test.want {
			t.Fatalf("semanticChatEndpoint(%q, %q) = %q, %v; expected %q", test.base, test.style, actual, err, test.want)
		}
	}
	for _, invalid := range []string{
		"http://user:password@semantic-model:8000",
		"http://semantic-model:8000/v1",
		"http://semantic-model:8000?token=secret",
		"http://example.com",
	} {
		if _, err := semanticChatEndpoint(invalid, "openai"); err == nil {
			t.Fatalf("unsafe OpenAI endpoint was accepted: %q", invalid)
		}
	}
}

func TestSemanticModelRejectsUnsupportedAPIStyleBeforeRequest(t *testing.T) {
	model := &SemanticModel{Endpoint: "http://semantic-model:11434", Model: "qwen3:4b", APIStyle: "unsupported"}
	_, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{})
	if err == nil || !strings.Contains(err.Error(), "API style") {
		t.Fatalf("unsupported API-style error = %v", err)
	}
}
