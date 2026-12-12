package themis

import (
	"strings"
	"testing"
)

func channelPolicyFixture() ChannelPolicy {
	return ChannelPolicy{
		ID: "browser-uploads", Name: "AI browser uploads", Channel: "browser_upload", Enabled: true, Action: "warn",
		ActivityActions: []string{"upload"}, EntityCategories: []string{"pii"}, EndpointUsers: []string{`DOMAIN\analyst`},
		Providers: []string{"Gemini"}, Destinations: []string{"gemini.google.com"},
		WarningText: "Synthetic upload policy warning", PolicyURL: "https://policy.example.com/ai-dlp",
		OverrideAllowed: true, OverrideReasonRequired: true, MinimumAgentVersion: "0.1.18",
	}
}

func TestChannelPolicyWarnMatchAndValidation(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	policy := channelPolicyFixture()
	if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "policy-v1"); err != nil {
		t.Fatal(err)
	}
	decision, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{
		Channel: "browser_upload", Action: "upload", Provider: "Gemini", Host: "gemini.google.com", EndpointUser: `domain\analyst`, DataCategories: []string{"pii"}, HasFindings: true,
	})
	if !matched || decision.Action != "warn" || !decision.OverrideAllowed || !decision.OverrideReasonRequired {
		t.Fatalf("decision=%+v matched=%v", decision, matched)
	}
	if decision.PolicyID != "browser-uploads" || decision.PolicyVersion != "policy-v1" {
		t.Fatalf("policy identity=%+v", decision)
	}
}

func TestChannelPolicySpecificOffOverridesBroadBlock(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	broad := channelPolicyFixture()
	broad.Action = "block"
	broad.EndpointUsers = nil
	specific := broad
	specific.ID = "browser-uploads-analyst-off"
	specific.Action = "off"
	specific.EndpointUsers = []string{`DOMAIN\analyst`}
	if err := engine.SetChannelPolicies([]ChannelPolicy{broad, specific}, "policy-v1"); err != nil {
		t.Fatal(err)
	}
	decision, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload", Provider: "Gemini", Host: "gemini.google.com", EndpointUser: `DOMAIN\analyst`, DataCategories: []string{"pii"}, HasFindings: true})
	if !matched || decision.Action != "off" || decision.PolicyID != specific.ID {
		t.Fatalf("decision=%+v matched=%v", decision, matched)
	}
}

func TestChannelPolicyRejectsUnsafeSignedData(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	policy := channelPolicyFixture()
	policy.WarningText = "bad\nwarning"
	if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "policy-v1"); err == nil || !strings.Contains(err.Error(), "warning") {
		t.Fatalf("unsafe warning accepted: %v", err)
	}
}
