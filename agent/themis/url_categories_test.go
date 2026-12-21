// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
	"time"
)

func TestCanonicalURLCategoryAliases(t *testing.T) {
	cases := map[string]string{
		"Adult Content": "adult_content", "PORNOGRAPHY": "adult_content", "adults-only": "adult_content",
		"Betting": "gambling", "sports betting": "gambling", "CASINO": "gambling",
		"credential-phishing": "phishing", "Credential Theft": "phishing",
		"Gen AI": "ai_tools", "artificial intelligence": "ai_tools",
		"Cloud Storage": "online_storage", "social-media": "social_networking",
		"high risk": "risky", "Poor-Reputation": "low_reputation",
		"Custom-Provider Label": "custom-provider label",
	}
	for input, expected := range cases {
		if actual := CanonicalURLCategory(input); actual != expected {
			t.Errorf("CanonicalURLCategory(%q)=%q, want %q", input, actual, expected)
		}
	}
	if aliases := canonicalURLCategories([]string{"adult", "pornography", "Adult Content", "gambling", "betting"}); len(aliases) != 2 || aliases[0] != "adult_content" || aliases[1] != "gambling" {
		t.Fatalf("canonical aliases=%v", aliases)
	}
}

func TestProviderAliasMatchesSignedCanonicalPolicy(t *testing.T) {
	provider := urlVerdictProviderFunc(func(context.Context, string) (URLVerdict, error) {
		return URLVerdict{Provider: "taxonomy-test", ProviderVersion: "v1", Categories: []string{"Adult Content", "PORNOGRAPHY"}, Confidence: 0.95, ExpiresAt: time.Now().UTC().Add(5 * time.Minute)}, nil
	})
	engine, err := NewEngine(Options{Mode: "balanced", URLVerdicts: provider})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := engine.SetChannelPolicies([]ChannelPolicy{{ID: "adult-block", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"adult_content"}, MinimumAgentVersion: "0.1.26"}}, "taxonomy-v1"); err != nil {
		t.Fatal(err)
	}
	decision, matched, verdict, err := engine.EvaluateWebPolicy(context.Background(), Flow{URL: "https://synthetic.example/"}, "web_access")
	if err != nil || !matched || decision.Action != "block" || verdict == nil || len(verdict.Categories) != 1 || verdict.Categories[0] != "adult_content" {
		t.Fatalf("decision=%+v matched=%v verdict=%+v err=%v", decision, matched, verdict, err)
	}
}
