// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
)

func TestThemisWebSocketPreservesBrowserIdentity(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, "wss://substrate.office.com/m365Copilot/Chathub/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	browserAgent := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/157.0.0.0 Safari/537.36"
	request.Header.Set("Origin", "https://copilot.com")
	request.Header.Set("User-Agent", browserAgent)
	request.Header.Set("Cookie", "session=placeholder")
	parsed, _ := url.Parse(request.URL.String())
	proxy := &Proxy{}
	cfg := config.Defaults()
	headers := proxy.buildWSForwardHeaders(request, parsed, cfg, nil)
	if got := headers.Get("Origin"); got != "https://substrate.office.com" {
		t.Fatalf("default rewritten Origin = %q", got)
	}
	if got := headers.Get("User-Agent"); !strings.HasSuffix(got, " pipelock/") && !strings.Contains(got, " pipelock/") {
		t.Fatalf("default User-Agent lost Pipelock suffix: %q", got)
	}
	if headers.Get("Cookie") != "" {
		t.Fatal("default Pipelock cookie behavior changed")
	}

	cfg.WebSocketProxy.OriginPolicy = config.OriginPolicyForward
	cfg.WebSocketProxy.PreserveUserAgent = true
	cfg.WebSocketProxy.ForwardCookies = true
	headers = proxy.buildWSForwardHeaders(request, parsed, cfg, nil)
	if got := headers.Get("Origin"); got != "https://copilot.com" {
		t.Errorf("Origin = %q, want original browser Origin", got)
	}
	if got := headers.Get("User-Agent"); got != browserAgent {
		t.Errorf("User-Agent = %q, want unchanged browser identity", got)
	}
	if got := headers.Get("Cookie"); got != "session=placeholder" {
		t.Errorf("Cookie = %q, want original session cookie", got)
	}
}
