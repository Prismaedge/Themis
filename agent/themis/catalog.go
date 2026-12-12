// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"net"
	"net/url"
	"path/filepath"
	"strings"
)

type providerSignature struct {
	provider  string
	hosts     []string
	processes []string
}

var providerCatalog = []providerSignature{
	{provider: "Gemini", hosts: []string{"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "geminiweb-pa.clients6.google.com", "signaler-pa.clients6.google.com", "push.clients6.google.com"}, processes: []string{"gemini.exe"}},
	{provider: "Microsoft Copilot", hosts: []string{"copilot.com", "copilot.microsoft.com", "copilot.cloud.microsoft", "api.githubcopilot.com", "copilot.github.com", "substrate.office.com", "go.trouter.skype.com"}, processes: []string{"copilot.exe"}},
	{provider: "DeepSeek", hosts: []string{"chat.deepseek.com", "api.deepseek.com", "cdn.deepseek.com"}, processes: []string{"deepseek.exe"}},
	{provider: "Grok", hosts: []string{"grok.com", "x.ai", "api.x.ai"}, processes: []string{"grok.exe"}},
	{provider: "Kimi", hosts: []string{"kimi.com", "kimi.moonshot.cn", "api.moonshot.cn", "api.moonshot.ai"}, processes: []string{"kimi.exe", "kimi-desktop.exe"}},
	{provider: "OpenAI", hosts: []string{"chatgpt.com", "chat.openai.com", "api.openai.com", "auth0.openai.com", "ab.chatgpt.com"}, processes: []string{"chatgpt.exe"}},
	{provider: "Azure OpenAI", hosts: []string{"openai.azure.com", "cognitiveservices.azure.com"}, processes: nil},
	{provider: "Anthropic", hosts: []string{"claude.ai", "api.anthropic.com", "console.anthropic.com", "claudeusercontent.com"}, processes: []string{"claude.exe"}},
	{provider: "Perplexity", hosts: []string{"perplexity.ai", "api.perplexity.ai", "pplx.ai"}, processes: []string{"perplexity.exe"}},
	{provider: "Mistral", hosts: []string{"chat.mistral.ai", "lechat.mistral.ai", "api.mistral.ai"}, processes: []string{"mistral.exe"}},
	{provider: "Meta AI", hosts: []string{"meta.ai"}, processes: nil},
	{provider: "Character.AI", hosts: []string{"character.ai"}, processes: []string{"character.exe"}},
	{provider: "Poe", hosts: []string{"poe.com"}, processes: []string{"poe.exe"}},
	{provider: "Hugging Face", hosts: []string{"huggingface.co", "api-inference.huggingface.co"}, processes: nil},
	{provider: "Qwen", hosts: []string{"qwen.ai", "chat.qwen.ai", "dashscope.aliyuncs.com"}, processes: []string{"qwen.exe"}},
	{provider: "Doubao", hosts: []string{"doubao.com"}, processes: []string{"doubao.exe"}},
	{provider: "Zhipu AI", hosts: []string{"chat.zhipuai.cn", "open.bigmodel.cn"}, processes: []string{"zhipu.exe"}},
	{provider: "Cohere", hosts: []string{"cohere.com", "api.cohere.com", "dashboard.cohere.com"}, processes: nil},
	{provider: "OpenRouter", hosts: []string{"openrouter.ai"}, processes: nil},
	{provider: "Groq", hosts: []string{"groq.com", "api.groq.com"}, processes: nil},
	{provider: "Together AI", hosts: []string{"together.ai", "api.together.xyz"}, processes: nil},
	{provider: "Fireworks AI", hosts: []string{"fireworks.ai", "api.fireworks.ai"}, processes: nil},
	{provider: "Ollama", hosts: []string{"ollama.com"}, processes: []string{"ollama.exe"}},
}

func hostFromFlow(flow Flow) string {
	if flow.Host != "" {
		return normalizeHost(flow.Host)
	}
	parsed, err := url.Parse(flow.URL)
	if err != nil {
		return ""
	}
	return normalizeHost(parsed.Host)
}

func normalizeHost(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return strings.TrimSuffix(raw, ".")
}

func hostMatches(host, suffix string) bool {
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func attributeFlow(flow Flow, approved map[string]bool) Attribution {
	host := hostFromFlow(flow)
	process := strings.ToLower(filepath.Base(strings.TrimSpace(flow.Peer.ProcessName)))
	if process == "" && flow.Peer.ProcessID > 0 {
		process = strings.ToLower(filepath.Base(ResolveProcessName(flow.Peer.ProcessID)))
	}
	for _, signature := range providerCatalog {
		hostHit := false
		for _, candidate := range signature.hosts {
			if hostMatches(host, candidate) {
				hostHit = true
				break
			}
		}
		processHit := false
		for _, candidate := range signature.processes {
			if process == candidate {
				processHit = true
				break
			}
		}
		if !hostHit && !processHit {
			continue
		}
		serviceName := flow.ServiceName
		if serviceName == "" {
			serviceName = signature.provider
		}
		attribution := Attribution{Provider: signature.provider, ServiceName: serviceName, ShadowAI: !approved[signature.provider]}
		switch {
		case flow.Transport == TransportMCP:
			attribution.Channel = "mcp"
			attribution.Evidence = "mcp_destination"
			attribution.Confidence = 0.95
			if processHit {
				attribution.Evidence = "mcp_process+destination"
				attribution.Confidence = 0.98
			}
		case hostHit && processHit:
			attribution.Channel = "desktop_or_browser"
			attribution.Evidence = "process+destination"
			attribution.Confidence = 0.98
		case processHit:
			attribution.Channel = "installed_application"
			attribution.Evidence = "process"
			attribution.Confidence = 0.75
		default:
			attribution.Channel = "web_or_api"
			attribution.Evidence = "destination"
			attribution.Confidence = 0.85
		}
		attribution.IdentitySource = flow.IdentitySource
		if attribution.IdentitySource == "" {
			attribution.IdentitySource = attribution.Evidence
		}
		return attribution
	}
	if flow.Transport == TransportMCP {
		serviceName := flow.ServiceName
		if serviceName == "" {
			serviceName = "Unnamed MCP service"
		}
		evidence := "mcp_protocol"
		confidence := 0.80
		if flow.IdentitySource == "verified-local-session" {
			evidence = "mcp_verified_identity"
			confidence = 0.95
		} else if flow.ServiceName != "" {
			evidence = "mcp_declared_identity"
			confidence = 0.85
		}
		return Attribution{Provider: "MCP Service", ServiceName: serviceName, Channel: "mcp", Evidence: evidence, IdentitySource: evidence, Confidence: confidence, ShadowAI: !approved["MCP Service"]}
	}
	return Attribution{Provider: "Unclassified", Evidence: "none", ShadowAI: false}
}
