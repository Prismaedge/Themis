// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyUpdateManifest(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manifest := &agentUpdateManifest{Version: "0.1.1", URL: "/downloads/agent/themis-agent.exe", SHA256: "abc123"}
	manifest.Payload = manifest.Version + "\n" + manifest.URL + "\n" + manifest.SHA256
	manifest.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(private, []byte(manifest.Payload)))
	if err := verifyUpdateManifest(manifest, public); err != nil {
		t.Fatal(err)
	}
	manifest.SHA256 = "different"
	if err := verifyUpdateManifest(manifest, public); err == nil {
		t.Fatal("expected payload mismatch")
	}
}

func TestReadUpdatePublicKey(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "update-public.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: encoded}), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readUpdatePublicKey(path); err != nil {
		t.Fatal(err)
	}
}

func TestVersionNewer(t *testing.T) {
	for _, tc := range []struct {
		candidate, current string
		want               bool
	}{
		{"0.1.1", "0.1.0", true}, {"0.1.0", "0.1.1", false}, {"0.2.0", "0.1.9", true}, {"0.1.0", "0.1.0", false},
	} {
		if got := versionNewer(tc.candidate, tc.current); got != tc.want {
			t.Fatalf("versionNewer(%q,%q)=%v want %v", tc.candidate, tc.current, got, tc.want)
		}
	}
}
