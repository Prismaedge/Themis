package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestPolicySyncAppliesVerifiedSemanticPolicyAndRejectsTampering(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	manifest := signedChannelPolicyManifest(t, privateKey, "semantic-v1", nil)
	semantic := &themis.SemanticAnalysisPolicy{
		Enabled: true, EndpointIDs: []string{"NGHKPC1002"}, ContentMode: "redacted", MaxTextBytes: 262144,
		RetentionSeconds: 120, Engines: []string{"presidio", "ai_guardrail"},
	}
	manifest.SemanticAnalysis = semantic
	manifest.SemanticAnalysisPayload = manifest.Version + "\n" + mustJSON(semantic)
	manifest.SemanticAnalysisSignature = base64.StdEncoding.EncodeToString(ed25519.Sign(privateKey, []byte(manifest.SemanticAnalysisPayload)))
	engine, server, _ := channelPolicySyncHarness(t, manifest)
	if err := syncSignedPolicies(context.Background(), engine, &browserMediator{}, server.URL, publicKey); err != nil {
		t.Fatal(err)
	}
	if !engine.SemanticAnalysisEnabled("NGHKPC1002") || engine.SemanticAnalysisEnabled("OTHER-ENDPOINT") {
		t.Fatal("signed semantic endpoint scope was not applied")
	}
	manifest.Version = "semantic-v2"
	manifest.SemanticAnalysisPayload = manifest.Version + "\n" + mustJSON(&themis.SemanticAnalysisPolicy{
		Enabled: true, EndpointIDs: []string{"OTHER-ENDPOINT"}, ContentMode: "redacted", MaxTextBytes: 262144,
		RetentionSeconds: 120, Engines: []string{"presidio", "ai_guardrail"},
	})
	tamperedServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(manifest)
	}))
	defer tamperedServer.Close()
	if err := syncSignedPolicies(context.Background(), engine, &browserMediator{}, tamperedServer.URL, publicKey); err == nil {
		t.Fatal("tampered semantic policy was accepted")
	}
	if engine.PolicyHash() == "semantic-v2" {
		t.Fatal("policy hash advanced after semantic signature rejection")
	}
	if !engine.SemanticAnalysisEnabled("NGHKPC1002") {
		t.Fatal("previously verified semantic policy was not preserved")
	}
}
