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
	ordered := engine.ChannelPolicies()
	if len(ordered) != 2 || ordered[0].ID != specific.ID || ordered[0].Priority != 1 || ordered[1].Priority != 2 {
		t.Fatalf("legacy policy migration order=%+v", ordered)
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

func TestChannelPolicyExplicitPriorityUsesFirstMatch(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	broad := channelPolicyFixture()
	broad.ID, broad.Action, broad.Priority = "broad-block", "block", 2
	broad.EndpointUsers = nil
	exception := broad
	exception.ID, exception.Action, exception.Priority = "first-allow", "off", 1
	if err := engine.SetChannelPolicies([]ChannelPolicy{broad, exception}, "ordered-v1"); err != nil {
		t.Fatal(err)
	}
	decision, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload", Provider: "Gemini", Host: "gemini.google.com", DataCategories: []string{"pii"}, HasFindings: true})
	if !matched || decision.PolicyID != exception.ID || decision.Action != "off" {
		t.Fatalf("ordered first match=%+v, matched=%v", decision, matched)
	}
}

func TestChannelPolicyRejectsIncompleteOrDuplicatePriorities(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	first := channelPolicyFixture()
	first.Priority = 1
	second := first
	second.ID = "missing-priority"
	if err := engine.SetChannelPolicies([]ChannelPolicy{first, second}, "bad-priorities-v1"); err == nil {
		t.Fatal("mixed legacy and explicit priorities accepted")
	}
	second.Priority = 1
	if err := engine.SetChannelPolicies([]ChannelPolicy{first, second}, "duplicate-priorities-v1"); err == nil {
		t.Fatal("duplicate priorities accepted")
	}
}

func TestChannelPolicyObjectMetadataIsValidatedAndPreserved(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	policy := channelPolicyFixture()
	policy.RuleType = "genai"
	policy.EventType = "file_upload"
	policy.InternalAssetIDs = []string{"research-sites"}
	policy.DataTypeIDs = []string{"customer-identities"}
	policy.FileProfileID = "documents"
	policy.Comments = "Synthetic administrative metadata"
	if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "objects-v1"); err != nil {
		t.Fatal(err)
	}
	stored := engine.ChannelPolicies()
	if len(stored) != 1 || stored[0].RuleType != "genai" || stored[0].FileProfileID != "documents" || stored[0].Comments == "" {
		t.Fatalf("object metadata not preserved: %+v", stored)
	}
	invalid := channelPolicyFixture()
	invalid.FileProfileID = "invalid profile id"
	if err := engine.SetChannelPolicies([]ChannelPolicy{invalid}, "objects-v2"); err == nil {
		t.Fatal("invalid file profile reference was accepted")
	}
}
