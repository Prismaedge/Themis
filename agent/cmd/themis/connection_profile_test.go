// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestConnectionProfilePassthroughCompilesCopilotRules(t *testing.T) {
	profiles := []signedConnectionProfile{{
		ID: "copilot", Provider: "Microsoft Copilot", Enabled: true,
		BypassDomains: []string{"*.cloudflare.com"},
		BypassURLs:    []string{"https://*.cloudflare.com/*"},
	}}
	got, err := connectionProfilePassthrough(profiles, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "*.cloudflare.com" {
		t.Fatalf("passthrough = %#v, want one deduplicated Cloudflare rule", got)
	}
	profiles[0].Enabled = false
	got, err = connectionProfilePassthrough(profiles, nil)
	if err != nil || len(got) != 0 {
		t.Fatalf("disabled profile produced passthrough %#v, %v", got, err)
	}
	profiles[0].Enabled = true
	profiles[0].BypassURLs = []string{"http://insecure.example.com/*"}
	if _, err := connectionProfilePassthrough(profiles, nil); err == nil {
		t.Fatal("non-HTTPS URL was accepted for HTTPS-inspection bypass")
	}
}

func TestMandatoryMicrosoftPassthroughSurvivesDisabledProfile(t *testing.T) {
	existing := requiredGatewayPassthrough([]string{"*.cloudflare.com", "*.msftauth.net"})
	got, err := connectionProfilePassthrough([]signedConnectionProfile{{ID: "copilot", Enabled: false}}, existing)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 4 {
		t.Fatalf("passthrough = %#v, want Cloudflare plus mandatory Microsoft hosts", got)
	}
	for _, required := range []string{"*.msauth.net", "*.msftauth.net", "browser.events.data.microsoft.com"} {
		found := false
		for _, host := range got {
			if host == required {
				found = true
			}
		}
		if !found {
			t.Errorf("mandatory host %q missing from %#v", required, got)
		}
	}
}

func TestSignedProfileSerializationMatchesManagement(t *testing.T) {
	profile := signedConnectionProfile{ID: "copilot", Provider: "Microsoft Copilot", Enabled: true, BypassDomains: []string{"*.cloudflare.com"}, BypassURLs: []string{"https://*.cloudflare.com/*"}, InspectionMode: "conversation", InspectionDomains: []string{"copilot.com"}, InspectionURLs: []string{"https://copilot.com/chat/*"}}
	expected := `{"id":"copilot","provider":"Microsoft Copilot","enabled":true,"bypass_domains":["*.cloudflare.com"],"bypass_urls":["https://*.cloudflare.com/*"],"inspection_mode":"conversation","inspection_domains":["copilot.com"],"inspection_urls":["https://copilot.com/chat/*"]}`
	if got := mustJSON(profile); got != expected {
		t.Fatalf("signed profile JSON mismatch:\n%s\n%s", got, expected)
	}
}

func TestSignedConnectionProfileManifestVerification(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	allowContinue, failClosed := true, true
	policies := []signedPolicyItem{{ID: "secret-egress", Enabled: true, Action: "block", BrowserContinue: &allowContinue, BrowserFailClosed: &failClosed}}
	profiles := []signedConnectionProfile{{ID: "copilot", Provider: "Microsoft Copilot", Enabled: true, BypassDomains: []string{"*.cloudflare.com"}, BypassURLs: []string{"https://*.cloudflare.com/*"}}}
	manifest := signedPolicyManifest{Version: "profile-v1", Policies: policies, Profiles: profiles}
	manifest.Payload = manifest.Version + "\n" + mustJSON(manifest.Policies)
	manifest.ProfilesPayload = manifest.Version + "\n" + mustJSON(manifest.Profiles)
	manifest.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.Payload)))
	manifest.ProfilesSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.ProfilesPayload)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(manifest)
	}))
	defer server.Close()
	engine, err := themis.NewEngine(themis.Options{Mode: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := syncSignedPolicies(t.Context(), engine, &browserMediator{}, server.URL, publicKey); err != nil {
		t.Fatal(err)
	}
	if engine.PolicyHash() != "profile-v1" {
		t.Fatalf("policy version = %q", engine.PolicyHash())
	}
}

func TestDefaultCopilotInspectionDomainsIncludeGraphBinding(t *testing.T) {
	got := connectionInspectionDomains(nil)
	if !slices.Contains(got, "graph.microsoft.com") {
		t.Fatal("built-in Copilot scope does not include Graph upload-session binding")
	}
	if slices.Contains(got, "*.sharepoint.com") {
		t.Fatal("built-in Copilot scope broadly includes SharePoint")
	}
}

func TestConnectionInspectionDomainsUsesConversationScope(t *testing.T) {
	profiles := []signedConnectionProfile{
		{ID: "copilot", Enabled: true, InspectionMode: "conversation", InspectionDomains: []string{"copilot.com", "substrate.office.com"}},
		{ID: "gemini", Enabled: true, InspectionMode: "conversation", InspectionDomains: []string{"gemini.google.com", "geminiweb-pa.clients6.google.com"}},
		{ID: "deepseek", Enabled: true, InspectionMode: "discovery", InspectionDomains: []string{"chat.deepseek.com"}},
	}
	got := connectionInspectionDomains(profiles)
	want := []string{"copilot.com", "gemini.google.com", "geminiweb-pa.clients6.google.com", "substrate.office.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("inspection domains = %#v, want %#v", got, want)
	}
	profiles[0].Enabled = false
	profiles[1].Enabled = false
	if got := connectionInspectionDomains(profiles); len(got) != 0 {
		t.Fatalf("disabled conversation scope still inspects hosts: %#v", got)
	}
}

func TestSignedSecretEgressProjectsBrowserPolicy(t *testing.T) {
	allowContinue, failClosed := true, true
	policies := []signedPolicyItem{{ID: "secret-egress", Enabled: true, Action: "block", BrowserContinue: &allowContinue, BrowserFailClosed: &failClosed}}
	projected := browserPolicyFor(policies)
	if projected.Action != "block" || !projected.AllowContinue || !projected.FailClosed {
		t.Fatalf("browser policy=%+v", projected)
	}
}
