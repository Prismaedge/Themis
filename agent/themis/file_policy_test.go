// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import "testing"

func TestFileBlockAndPreventHaveDistinctFindingRequirements(t *testing.T) {
	engine, err := NewEngine(Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	policies := []ChannelPolicy{
		{ID: "block-all", Priority: 1, Channel: "browser_upload", Enabled: true, Action: "block", MinimumAgentVersion: "0.1.26"},
		{ID: "prevent-pii", Priority: 2, Channel: "browser_upload", Enabled: true, Action: "prevent", EntityCategories: []string{"HKID"}, MinimumAgentVersion: "0.1.26"},
	}
	if err := engine.SetChannelPolicies(policies, "files-v1"); err != nil {
		t.Fatal(err)
	}
	decision, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload"})
	if !matched || decision.PolicyID != "block-all" || decision.Action != "block" {
		t.Fatalf("unconditional block=%+v matched=%v", decision, matched)
	}
	if err := engine.SetChannelPolicies(policies[1:], "files-v2"); err != nil {
		t.Fatal(err)
	}
	if _, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload"}); matched {
		t.Fatal("Prevent matched without selected data-type evidence")
	}
	decision, matched = engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload", HasFindings: true, DataCategories: []string{"HKID"}, Matches: []ChannelPolicyMatch{{Categories: []string{"HKID"}, Count: 1}}})
	if !matched || decision.Action != "prevent" {
		t.Fatalf("Prevent with evidence=%+v matched=%v", decision, matched)
	}
}

func TestFileProfileSizeAndInspectionFailureModes(t *testing.T) {
	engine, err := NewEngine(Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	policy := ChannelPolicy{
		ID: "profile-ask", Channel: "browser_upload", Enabled: true, Action: "warn", WarningText: "Confirm", EntityCategories: []string{"HKID"},
		FileProfileID: "documents", FileSizeLimitBytes: 1024, UploadSizeExceeded: "block", UploadInspectionError: "allow", MinimumAgentVersion: "0.1.26",
	}
	if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "files-v3"); err != nil {
		t.Fatal(err)
	}
	oversized, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload", FileSize: 2048})
	if !matched || oversized.Action != "block" || oversized.ReasonCode != "file_size_exceeded" {
		t.Fatalf("oversized=%+v matched=%v", oversized, matched)
	}
	incomplete, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload", FileSize: 512, InspectionIncomplete: true})
	if !matched || incomplete.Action != "off" || incomplete.ReasonCode != "inspection_incomplete_open" {
		t.Fatalf("incomplete=%+v matched=%v", incomplete, matched)
	}
	policy.Action = "block"
	policy.UploadSizeExceeded = "allow"
	if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "files-v4"); err != nil {
		t.Fatal(err)
	}
	blocked, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_upload", Action: "upload", FileSize: 2048})
	if !matched || blocked.Action != "block" {
		t.Fatalf("unconditional Block was weakened=%+v matched=%v", blocked, matched)
	}
}
