// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package atlas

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
	{provider: "Gemini", hosts: []string{"gemini.google.com", "aistudio.google.com", "generativelanguage.googleapis.com"}, processes: []string{"gemini.exe"}},
	{provider: "Microsoft Copilot", hosts: []string{"copilot.com", "copilot.microsoft.com", "copilot.cloud.microsoft", "api.githubcopilot.com", "copilot.github.com"}, processes: []string{"copilot.exe"}},
	{provider: "DeepSeek", hosts: []string{"chat.deepseek.com", "api.deepseek.com"}, processes: []string{"deepseek.exe"}},
	{provider: "Grok", hosts: []string{"grok.com", "x.ai", "api.x.ai"}, processes: []string{"grok.exe"}},
	{provider: "Kimi", hosts: []string{"kimi.com", "kimi.moonshot.cn", "api.moonshot.cn", "api.moonshot.ai"}, processes: []string{"kimi.exe", "kimi-desktop.exe"}},
	{provider: "OpenAI", hosts: []string{"chatgpt.com", "api.openai.com"}, processes: []string{"chatgpt.exe"}},
	{provider: "Anthropic", hosts: []string{"claude.ai", "api.anthropic.com"}, processes: []string{"claude.exe"}},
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
		attribution := Attribution{Provider: signature.provider, ShadowAI: !approved[signature.provider]}
		switch {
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
		return attribution
	}
	return Attribution{Provider: "Unclassified", Evidence: "none", ShadowAI: false}
}
