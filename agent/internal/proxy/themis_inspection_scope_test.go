// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"github.com/Prismaedge/Themis/agent/internal/config"
	"testing"
)

func TestThemisInspectionAllowlistOverridesBroadBypass(t *testing.T) {
	cfg := config.Defaults()
	cfg.TLSInterception.Enabled = true
	cfg.TLSInterception.LimitToInspectionDomains = true
	cfg.TLSInterception.InspectionDomains = []string{"copilot.com", "substrate.office.com"}
	cfg.TLSInterception.PassthroughDomains = []string{"*.microsoft.com", "*.cloudflare.com"}
	for _, host := range []string{"copilot.com", "substrate.office.com"} {
		if !shouldInterceptHost(host, cfg) {
			t.Errorf("conversation host %q was not inspected", host)
		}
	}
	for _, host := range []string{"gemini.google.com", "challenges.cloudflare.com", "login.microsoftonline.com", "example.com"} {
		if shouldInterceptHost(host, cfg) {
			t.Errorf("discovery-only host %q was intercepted", host)
		}
	}
	cfg.TLSInterception.InspectionDomains = nil
	if shouldInterceptHost("gemini.google.com", cfg) {
		t.Fatal("empty conversation allowlist should be discovery-only")
	}
	cfg.TLSInterception.LimitToInspectionDomains = false
	if shouldInterceptHost("challenges.cloudflare.com", cfg) {
		t.Fatal("legacy passthrough was not preserved")
	}
	if !shouldInterceptHost("gemini.google.com", cfg) {
		t.Fatal("empty allowlist should preserve legacy inspection")
	}
}
