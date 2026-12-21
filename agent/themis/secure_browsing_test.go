// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import "testing"

func boolPointer(value bool) *bool { return &value }

func TestSecureBrowsingSettingsResolveByPriorityAndSource(t *testing.T) {
	engine, err := NewEngine(Options{Mode: "balanced", EndpointUser: `DOMAIN\analyst`})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	policies := []ChannelPolicy{
		{ID: "password-first", Priority: 1, Channel: "password_reuse", Enabled: true, Action: "warn", ProtectedDestinations: []string{"login.corp.example"}, Exclusions: []string{"trusted.example"}, SafeSearch: boolPointer(true), WarningText: "Confirm password reuse", MinimumAgentVersion: "0.1.26"},
		{ID: "password-later", Priority: 2, Channel: "password_reuse", Enabled: true, Action: "block", ProtectedDestinations: []string{"other.example"}, MinimumAgentVersion: "0.1.26"},
		{ID: "incognito", Priority: 3, Channel: "phishing_protection", Enabled: true, Action: "block", SearchReputation: boolPointer(true), IncognitoMode: "disable", MinimumAgentVersion: "0.1.26"},
	}
	if err := engine.SetChannelPolicies(policies, "secure-v1"); err != nil {
		t.Fatal(err)
	}
	settings := engine.SecureBrowsingSettings()
	if settings.PasswordReuseAction != "warn" || len(settings.ProtectedDestinations) != 1 || settings.ProtectedDestinations[0] != "login.corp.example" || !settings.SafeSearch || !settings.SearchReputation || settings.IncognitoMode != "disable" {
		t.Fatalf("settings=%+v", settings)
	}
}

func TestSecureBrowsingExclusionAndVerifiedReuseSignal(t *testing.T) {
	engine, err := NewEngine(Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := engine.SetChannelPolicies([]ChannelPolicy{{ID: "reuse", Channel: "password_reuse", Enabled: true, Action: "block", Exclusions: []string{"trusted.example"}, MinimumAgentVersion: "0.1.26"}}, "secure-v2"); err != nil {
		t.Fatal(err)
	}
	if _, matched := engine.WebPolicyDecision(Flow{URL: "https://personal.example/login"}, "password_reuse"); matched {
		t.Fatal("password-field metadata without verified reuse matched")
	}
	if _, matched := engine.WebPolicyDecision(Flow{URL: "https://personal.example/login", PasswordReuseVerified: true}, "password_reuse"); !matched {
		t.Fatal("verified reuse did not match")
	}
	if _, matched := engine.WebPolicyDecision(Flow{URL: "https://trusted.example/login", PasswordReuseVerified: true}, "password_reuse"); matched {
		t.Fatal("excluded destination matched")
	}
}

func TestSecureBrowsingFieldsRejectUnrelatedChannels(t *testing.T) {
	if err := ValidateChannelPolicies([]ChannelPolicy{{ID: "invalid", Channel: "web_access", Enabled: true, Action: "block", SafeSearch: boolPointer(true), MinimumAgentVersion: "0.1.26"}}); err == nil {
		t.Fatal("web access accepted secure browsing-only settings")
	}
}
