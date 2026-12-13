// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
)

func webPolicyFixture(id, channel, action string) ChannelPolicy {
	return ChannelPolicy{
		ID: id, Name: id, Channel: channel, Enabled: true, Action: action,
		MinimumAgentVersion: "0.1.18",
	}
}

func TestWebAccessPolicyBlocksDestinationAndExactOffOverrides(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced", EndpointUser: `DOMAIN\analyst`})
	broad := webPolicyFixture("untrusted-web", "web_access", "block")
	broad.ActivityActions = []string{"connect"}
	broad.Destinations = []string{"*.example.com"}
	exception := webPolicyFixture("approved-web", "web_access", "off")
	exception.ActivityActions = []string{"connect"}
	exception.Destinations = []string{"safe.example.com"}
	if err := engine.SetChannelPolicies([]ChannelPolicy{broad, exception}, "web-v1"); err != nil {
		t.Fatal(err)
	}
	blocked, err := engine.Inspect(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, URL: "https://files.example.com/upload", Host: "files.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Verdict != VerdictBlock || len(blocked.Findings) != 1 || blocked.Findings[0].Kind != "web_access" || blocked.RedactedText != "" {
		t.Fatalf("blocked decision=%+v", blocked)
	}
	override, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "web_access", Action: "connect", Host: "safe.example.com", URL: "https://safe.example.com/"})
	if !matched || override.Action != "off" || override.PolicyID != exception.ID {
		t.Fatalf("exact off override did not win: %+v, matched=%v", override, matched)
	}
}

func TestWebAccessPolicyAuditObservesWithoutBlocking(t *testing.T) {
	engine := testEngine(t, Options{Mode: "audit"})
	policy := webPolicyFixture("audit-web", "web_access", "block")
	policy.Destinations = []string{"https://*.example.com/private/*"}
	if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "web-audit-v1"); err != nil {
		t.Fatal(err)
	}
	decision, err := engine.Inspect(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, URL: "https://cloud.example.com/private/report"})
	if err != nil {
		t.Fatal(err)
	}
	if decision.Verdict != VerdictAllow {
		t.Fatalf("audit decision=%+v", decision)
	}
	found := false
	for _, finding := range decision.Findings {
		if finding.Kind == "web_access" && finding.Action == "observe" {
			found = true
		}
	}
	if !found {
		t.Fatalf("web access audit finding missing: %+v", decision)
	}
}

func TestFileExtensionPoliciesCoverMediatedDownloadAndEndpointUpload(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	download := webPolicyFixture("executable-downloads", "browser_download", "block")
	download.ActivityActions = []string{"download"}
	download.FileExtensions = []string{".exe"}
	upload := webPolicyFixture("executable-uploads", "browser_upload", "block")
	upload.ActivityActions = []string{"upload"}
	upload.FileExtensions = []string{".exe"}
	if err := engine.SetChannelPolicies([]ChannelPolicy{download, upload}, "files-v1"); err != nil {
		t.Fatal(err)
	}
	blocked, err := engine.Inspect(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionInbound, URL: "https://files.example.net/setup.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Verdict != VerdictBlock || blocked.Findings[0].RuleID != "executable-downloads" {
		t.Fatalf("download decision=%+v", blocked)
	}
	if _, matched := engine.ChannelPolicyDecision(ChannelPolicyContext{Channel: "browser_download", Action: "download", Host: "files.example.net", URL: "https://files.example.net/readme.pdf", FileExtension: ".pdf"}); matched {
		t.Fatal("PDF download unexpectedly matched executable policy")
	}

	activity := NewActivity(ChannelBrowserUpload, ActionUpload)
	activity.EndpointID, activity.EndpointUser, activity.Provider = "WIN11-TEST", `DOMAIN\analyst`, "OpenAI"
	activity.Destination.Host = "api.openai.com"
	activity.Artifact = &ArtifactMetadata{FileExtension: ".exe"}
	normalized, err := activity.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	uploadDecision, err := engine.Inspect(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Host: "api.openai.com", Activity: &normalized})
	if err != nil {
		t.Fatal(err)
	}
	if uploadDecision.Verdict != VerdictBlock || uploadDecision.Findings[0].RuleID != "executable-uploads" {
		t.Fatalf("upload decision=%+v", uploadDecision)
	}
}

func TestChannelPolicyRejectsInvalidExtension(t *testing.T) {
	engine := testEngine(t, Options{Mode: "balanced"})
	policy := webPolicyFixture("bad-extension", "browser_download", "block")
	policy.FileExtensions = []string{"exe"}
	if err := engine.SetChannelPolicies([]ChannelPolicy{policy}, "bad-v1"); err == nil {
		t.Fatal("invalid extension accepted")
	}
}
