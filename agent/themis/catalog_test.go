// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import "testing"

func TestExpandedProviderAttribution(t *testing.T) {
	cases := []struct {
		host     string
		provider string
	}{
		{"substrate.office.com", "Microsoft Copilot"},
		{"geminiweb-pa.clients6.google.com", "Gemini"},
		{"chat.deepseek.com", "DeepSeek"},
		{"kimi.moonshot.cn", "Kimi"},
		{"chatgpt.com", "OpenAI"},
		{"api.openai.com", "OpenAI"},
		{"mytenant.openai.azure.com", "Azure OpenAI"},
		{"perplexity.ai", "Perplexity"},
		{"api.mistral.ai", "Mistral"},
		{"api-inference.huggingface.co", "Hugging Face"},
		{"chat.qwen.ai", "Qwen"},
		{"openrouter.ai", "OpenRouter"},
	}
	for _, tc := range cases {
		attribution := attributeFlow(Flow{URL: "https://" + tc.host, Transport: TransportHTTP}, nil)
		if attribution.Provider != tc.provider || !attribution.ShadowAI {
			t.Errorf("host %s: attribution = %+v, want unapproved %s", tc.host, attribution, tc.provider)
		}
	}
}

func TestMCPServiceIdentityEvidence(t *testing.T) {
	attribution := attributeFlow(Flow{URL: "https://mcp.vendor.example", Transport: TransportMCP, ServiceName: "vendor-tools", IdentitySource: "verified-local-session"}, nil)
	if attribution.Provider != "MCP Service" || attribution.ServiceName != "vendor-tools" || attribution.IdentitySource != "mcp_verified_identity" || !attribution.ShadowAI {
		t.Fatalf("verified MCP attribution = %+v", attribution)
	}
	declared := attributeFlow(Flow{URL: "https://mcp.vendor.example", Transport: TransportMCP, ServiceName: "vendor-tools", IdentitySource: "transport-v2"}, nil)
	if declared.IdentitySource != "mcp_declared_identity" || declared.Confidence != 0.85 {
		t.Fatalf("declared MCP attribution = %+v", declared)
	}
}

func TestUnknownHTTPSIsNotMislabeledAsShadowAI(t *testing.T) {
	attribution := attributeFlow(Flow{URL: "https://ordinary.example.com", Transport: TransportHTTP}, nil)
	if attribution.Provider != "Unclassified" || attribution.ShadowAI {
		t.Fatalf("ordinary HTTPS was mislabeled: %+v", attribution)
	}
}

func TestApprovedProviderIsNotShadowAI(t *testing.T) {
	attribution := attributeFlow(Flow{URL: "https://chatgpt.com", Transport: TransportHTTP}, map[string]bool{"OpenAI": true})
	if attribution.Provider != "OpenAI" || attribution.ShadowAI {
		t.Fatalf("approved provider = %+v", attribution)
	}
}
