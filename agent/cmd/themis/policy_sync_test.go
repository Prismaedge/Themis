package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestPolicySyncRunsWithCentralGatewayAndNoBrowserListener(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest := signedPolicyManifest{Version: "browser-central-v1", Policies: []signedPolicyItem{{ID: "secret-egress", Enabled: true, Action: "block"}}}
	manifest.Payload = manifest.Version + "\n" + mustJSON(manifest.Policies)
	manifest.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.Payload)))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(manifest)
	}))
	defer server.Close()
	publicDER, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "update-public.pem")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdatePublicKey(keyPath); err != nil {
		t.Fatal(err)
	}
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	startPolicySync(ctx, engine, &browserMediator{}, &agentFlags{managementURL: server.URL, updatePublicKey: keyPath, gatewayProxy: "http://gateway.invalid:8888"})
	deadline := time.Now().Add(6 * time.Second)
	for engine.PolicyHash() != manifest.Version && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if engine.PolicyHash() != manifest.Version {
		directErr := syncSignedPolicies(ctx, engine, &browserMediator{}, server.URL, publicKey)
		t.Fatalf("browser policy did not synchronize with central gateway mediation; direct sync: %v", directErr)
	}
	if got := engine.BrowserScanSnapshot().BrowserPolicy.Action; got != "block" {
		t.Fatalf("browser action = %q", got)
	}
}

func signedChannelPolicyManifest(t *testing.T, privateKey ed25519.PrivateKey, version string, policies []themis.ChannelPolicy) signedPolicyManifest {
	t.Helper()
	manifest := signedPolicyManifest{Version: version, Policies: []signedPolicyItem{{ID: "secret-egress", Enabled: true, Action: "observe"}}}
	manifest.Payload = manifest.Version + "\n" + mustJSON(manifest.Policies)
	manifest.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.Payload)))
	manifest.ChannelPoliciesPayload = manifest.Version + "\n" + mustJSON(policies)
	manifest.ChannelPoliciesSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.ChannelPoliciesPayload)))
	return manifest
}

func channelPolicySyncHarness(t *testing.T, manifest signedPolicyManifest) (*themis.Engine, *httptest.Server, ed25519.PublicKey) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(manifest)
	}))
	t.Cleanup(server.Close)
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Close() })
	return engine, server, nil
}

func TestPolicySyncAppliesVerifiedChannelPolicies(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policies := []themis.ChannelPolicy{{
		ID: "browser-uploads", Name: "AI browser uploads", Channel: "browser_upload", Enabled: true, Action: "warn",
		WarningText: "Sensitive content may be leaving the approved AI boundary.", OverrideAllowed: true, OverrideReasonRequired: true,
		MinimumAgentVersion: "0.1.18",
	}}
	manifest := signedChannelPolicyManifest(t, privateKey, "channel-v1", policies)
	engine, server, _ := channelPolicySyncHarness(t, manifest)
	if err := syncSignedPolicies(context.Background(), engine, &browserMediator{}, server.URL, publicKey); err != nil {
		t.Fatalf("channel policy sync failed: %v", err)
	}
	applied := engine.ChannelPolicies()
	if len(applied) != 1 || applied[0].ID != "browser-uploads" || applied[0].Action != "warn" {
		t.Fatalf("applied channel policies = %+v", applied)
	}
	decision, ok := engine.ChannelPolicyDecision(themis.ChannelPolicyContext{Channel: "browser_upload", Action: "upload", HasFindings: true})
	if !ok || decision.Action != "warn" || !decision.OverrideAllowed || !decision.OverrideReasonRequired {
		t.Fatalf("decision = %+v, ok=%v", decision, ok)
	}
}

func TestPolicySyncRejectsTamperedChannelPolicies(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policies := []themis.ChannelPolicy{{
		ID: "browser-uploads", Name: "AI browser uploads", Channel: "browser_upload", Enabled: true, Action: "warn",
		WarningText: "Sensitive content may be leaving the approved AI boundary.", MinimumAgentVersion: "0.1.18",
	}}
	manifest := signedChannelPolicyManifest(t, privateKey, "channel-tamper-v1", policies)
	manifest.ChannelPoliciesPayload = manifest.Version + "\n" + mustJSON([]themis.ChannelPolicy{{ID: "browser-uploads", Channel: "browser_upload", Enabled: true, Action: "off", MinimumAgentVersion: "0.1.18"}})
	engine, server, _ := channelPolicySyncHarness(t, manifest)
	if err := syncSignedPolicies(context.Background(), engine, &browserMediator{}, server.URL, publicKey); err == nil {
		t.Fatal("expected tampered channel policy payload to be rejected")
	}
	if len(engine.ChannelPolicies()) != 0 {
		t.Fatal("tampered channel policies must not be applied")
	}
	if engine.PolicyHash() == manifest.Version {
		t.Fatal("policy hash must not advance on rejection")
	}
}

func TestPolicySyncRejectsInvalidChannelPolicy(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	policies := []themis.ChannelPolicy{{
		ID: "browser-uploads", Channel: "browser_upload", Enabled: true, Action: "warn", MinimumAgentVersion: "0.1.18",
	}}
	manifest := signedChannelPolicyManifest(t, privateKey, "channel-invalid-v1", policies)
	engine, server, _ := channelPolicySyncHarness(t, manifest)
	if err := syncSignedPolicies(context.Background(), engine, &browserMediator{}, server.URL, publicKey); err == nil {
		t.Fatal("expected warn policy without warning text to be rejected")
	}
	if len(engine.ChannelPolicies()) != 0 {
		t.Fatal("invalid channel policies must not be applied")
	}
}

func TestSignedURLVerdictRelayAndCachePolicy(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest := signedChannelPolicyManifest(t, privateKey, "url-relay-v1", []themis.ChannelPolicy{})
	allowStale := false
	manifest.BrowserSensor = &signedBrowserSensor{InspectionFailureMode: "fail_closed", URLVerdictRelayEnabled: true, URLVerdictCacheDays: 7, URLVerdictAllowStale: &allowStale}
	manifest.BrowserSensorPayload = manifest.Version + "\n" + mustJSON(manifest.BrowserSensor)
	manifest.BrowserSensorSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.BrowserSensorPayload)))
	manifest.URLVerdictRevision = 7
	manifest.URLVerdictRevisionPayload = fmt.Sprintf("%s\n%d", manifest.Version, manifest.URLVerdictRevision)
	manifest.URLVerdictRevisionSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.URLVerdictRevisionPayload)))
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/url-verdict/lookup" {
			calls++
			if r.Header.Get("Authorization") != "Bearer relay-management-token" {
				t.Errorf("missing relay authorization: %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(themis.URLVerdict{Provider: "themis-management-relay", ProviderVersion: "v1", Categories: []string{"gambling"}, Confidence: 0, ExpiresAt: time.Now().UTC().Add(15 * time.Minute)})
			return
		}
		_ = json.NewEncoder(w).Encode(manifest)
	}))
	defer server.Close()
	t.Setenv("THEMIS_MANAGEMENT_TOKEN", "relay-management-token")
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := syncSignedPolicies(context.Background(), engine, &browserMediator{}, server.URL, publicKey); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		verdict, err := engine.LookupURLVerdict(context.Background(), "https://gambling.example/")
		if err != nil || len(verdict.Categories) != 1 || verdict.Categories[0] != "gambling" {
			t.Fatalf("verdict=%+v err=%v", verdict, err)
		}
	}
	if calls != 1 {
		t.Fatalf("relay calls=%d", calls)
	}
	policy := engine.BrowserScanSnapshot().BrowserPolicy
	if policy.URLVerdictCacheDays != 7 || policy.URLVerdictAllowStale || policy.URLVerdictRevision != 7 {
		t.Fatalf("cache policy=%+v", policy)
	}
}

func TestReviewedRevisionManifestVerification(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest := signedPolicyManifest{Version: "v1", URLVerdictRevision: 7, URLVerdictRevisionPayload: "v1\n7"}
	manifest.URLVerdictRevisionSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.URLVerdictRevisionPayload)))
	revision, err := reviewedRevisionFromManifest(manifest, publicKey)
	if err != nil || revision != 7 {
		t.Fatalf("revision=%d err=%v", revision, err)
	}
	manifest.URLVerdictRevisionPayload = "v1\n8"
	if _, err := reviewedRevisionFromManifest(manifest, publicKey); err == nil {
		t.Fatal("tampered revision payload was accepted")
	}
	legacy, err := reviewedRevisionFromManifest(signedPolicyManifest{}, publicKey)
	if err != nil || legacy != 0 {
		t.Fatalf("legacy revision=%d err=%v", legacy, err)
	}
}
