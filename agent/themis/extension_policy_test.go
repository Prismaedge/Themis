package themis

import "testing"

const testBrowserExtensionID = "lgcmhecfokmbihbepahpgjkjgdhkddfk"

func browserExtensionPolicy(action string) ChannelPolicy {
	return ChannelPolicy{
		ID: "extension-disable", Name: "Disable Themis Browser Sensor", Channel: "browser_extension", RuleType: "extensions", EventType: "extension",
		Enabled: true, Action: action, ActivityActions: []string{"connect"}, EndpointUsers: []string{`DOMAIN\analyst`},
		ExtensionIDs: []string{testBrowserExtensionID}, ExtensionStores: []string{"local"}, ExtensionPermissions: []string{"nativeMessaging"}, MinimumAgentVersion: "0.1.22",
	}
}

func TestBrowserExtensionPolicyMatchesWithoutDetectorFindings(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced", EndpointUser: `DOMAIN\analyst`})
	if err := engine.SetChannelPolicies([]ChannelPolicy{browserExtensionPolicy("block")}, "extensions-v1"); err != nil {
		t.Fatal(err)
	}
	base := ChannelPolicyContext{Channel: "browser_extension", Action: "connect", EndpointUser: `domain\ANALYST`, ExtensionID: testBrowserExtensionID, Store: "local", Permissions: []string{"nativeMessaging", "storage"}}
	decision, matched := engine.ChannelPolicyDecision(base)
	if !matched || decision.Action != "block" {
		t.Fatalf("extension decision=%+v matched=%v", decision, matched)
	}
	stored := engine.ChannelPolicies()
	if len(stored) != 1 || len(stored[0].ExtensionIDs) != 1 || stored[0].RuleType != "extensions" || stored[0].EventType != "extension" {
		t.Fatalf("extension metadata not preserved: %+v", stored)
	}
	tests := []struct {
		name   string
		mutate func(*ChannelPolicyContext)
	}{
		{"different extension", func(context *ChannelPolicyContext) { context.ExtensionID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }},
		{"different store", func(context *ChannelPolicyContext) { context.Store = "chrome_web_store" }},
		{"missing permission", func(context *ChannelPolicyContext) { context.Permissions = []string{"storage"} }},
		{"different user", func(context *ChannelPolicyContext) { context.EndpointUser = `DOMAIN\other` }},
		{"different activity", func(context *ChannelPolicyContext) { context.Action = "submit" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			context := base
			test.mutate(&context)
			if decision, matched := engine.ChannelPolicyDecision(context); matched {
				t.Fatalf("unexpected match: %+v", decision)
			}
		})
	}
}

func TestBrowserExtensionOrderedAllowOverridesDisable(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced", EndpointUser: `DOMAIN\analyst`})
	allow := browserExtensionPolicy("off")
	allow.ID, allow.Priority = "extension-allow", 1
	disable := browserExtensionPolicy("block")
	disable.Priority = 2
	if err := engine.SetChannelPolicies([]ChannelPolicy{disable, allow}, "extensions-ordered-v1"); err != nil {
		t.Fatal(err)
	}
	decision, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_extension", Action: "connect", EndpointUser: `DOMAIN\analyst`, ExtensionID: testBrowserExtensionID, Store: "local", Permissions: []string{"nativeMessaging"}})
	if !matched || decision.Action != "off" || decision.PolicyID != allow.ID {
		t.Fatalf("ordered extension decision=%+v matched=%v", decision, matched)
	}
}

func TestBrowserExtensionPolicyRejectsInvalidTargets(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	tests := []struct {
		name   string
		mutate func(*ChannelPolicy)
	}{
		{"ID", func(policy *ChannelPolicy) { policy.ExtensionIDs = []string{"not-an-extension"} }},
		{"store", func(policy *ChannelPolicy) { policy.ExtensionStores = []string{"unknown_store"} }},
		{"permission", func(policy *ChannelPolicy) { policy.ExtensionPermissions = []string{"cookies"} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			policy := browserExtensionPolicy("block")
			test.mutate(&policy)
			if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "invalid-extension-v1"); err == nil {
				t.Fatal("invalid extension policy was accepted")
			}
		})
	}
}
