// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTestSICIdentity(t *testing.T) *sicIdentity {
	t.Helper()
	identity, _, err := generateSICIdentity("WIN11-SIC-TEST")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sic-identity.json")
	if err := saveSICIdentity(path, identity); err != nil {
		t.Fatal(err)
	}
	t.Setenv("THEMIS_SIC_IDENTITY_FILE", path)
	return identity
}

func TestManagementClientSignsRequestBodyAndTarget(t *testing.T) {
	identity := writeTestSICIdentity(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		block, _ := pem.Decode([]byte(identity.PublicKeyPEM))
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Error(err)
		}
		publicKey := parsed.(ed25519.PublicKey)
		canonical := canonicalSICRequest(r.Method, r.URL.RequestURI(), r.Header.Get("X-Themis-Timestamp"), r.Header.Get("X-Themis-Nonce"), body)
		signature, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Themis-Signature"))
		if err != nil || !ed25519.Verify(publicKey, canonical, signature) {
			t.Error("SIC request signature did not verify")
		}
		if r.Header.Get("X-Themis-Endpoint-Id") != identity.EndpointID || !strings.Contains(r.URL.RequestURI(), "endpoint_id=WIN11-SIC-TEST") {
			t.Error("SIC endpoint identity or signed target missing")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"accepted":true}`)
	}))
	defer server.Close()
	client, err := managementHTTPClient(server.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, server.URL+"/api/events?endpoint_id=WIN11-SIC-TEST", bytes.NewBufferString(`{"event_id":"synthetic"}`))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", response.StatusCode)
	}
}

func TestManagementClientTrustsPinnedCAAndRequiresTLS12(t *testing.T) {
	writeTestSICIdentity(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version < 0x0303 {
			t.Error("client negotiated a protocol below TLS 1.2")
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer server.Close()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caPath := filepath.Join(t.TempDir(), "management-ca.pem")
	if err := os.WriteFile(caPath, certificate, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("THEMIS_MANAGEMENT_CA_FILE", caPath)
	t.Setenv("THEMIS_MANAGEMENT_REQUIRE_HTTPS", "1")
	client, err := managementHTTPClient(server.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Get(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", response.StatusCode)
	}
}

func TestEnrollSICStoresIdentityWithoutActivationToken(t *testing.T) {
	identityPath := filepath.Join(t.TempDir(), "enrolled.json")
	t.Setenv("THEMIS_SIC_IDENTITY_FILE", identityPath)
	t.Setenv("THEMIS_ACTIVATION_TOKEN", "one-time-test-activation")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if request["activation_token"] != "one-time-test-activation" {
			t.Error("activation token not submitted")
		}
		publicPEM := request["public_key_pem"].(string)
		block, _ := pem.Decode([]byte(publicPEM))
		fingerprint := sha256.Sum256(block.Bytes)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"endpoint_id": request["endpoint_id"].(string), "key_fingerprint": hex.EncodeToString(fingerprint[:])})
	}))
	defer server.Close()
	identity, err := enrollSIC(context.Background(), server.URL, identityPath)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "one-time-test-activation") {
		t.Fatal("activation token was persisted in endpoint identity")
	}
	loaded, _, err := loadSICIdentity(identityPath)
	if err != nil || loaded.EndpointID != identity.EndpointID {
		t.Fatalf("stored identity did not reload: %+v, %v", loaded, err)
	}
}

func TestEnrolledEndpointRejectsNonLoopbackPlainHTTP(t *testing.T) {
	writeTestSICIdentity(t)
	if _, err := managementHTTPClient("http://management.example.com/api/events", time.Second); err == nil || !strings.Contains(err.Error(), "requires Management HTTPS") {
		t.Fatalf("plain HTTP was accepted for enrolled endpoint: %v", err)
	}
}

func TestSignedAgentUpdateManifestAndBinaryDownload(t *testing.T) {
	writeTestSICIdentity(t)
	t.Setenv("THEMIS_MANAGEMENT_TOKEN", "")
	t.Setenv("ProgramData", t.TempDir())
	binary := []byte("synthetic-signed-agent-update")
	digest := sha256.Sum256(binary)
	var paths []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.Header.Get("X-Themis-Signature") == "" || r.Header.Get("Authorization") != "" {
			t.Errorf("update request did not use signed-only authentication: %+v", r.Header)
		}
		switch r.URL.Path {
		case "/api/agent/manifest":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"version": "0.1.22", "url": "/downloads/agent/themis-agent.exe", "sha256": hex.EncodeToString(digest[:]),
			})
		case "/downloads/agent/themis-agent.exe":
			_, _ = w.Write(binary)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	manifest, err := fetchUpdateManifest(context.Background(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	staged, err := downloadUpdateBinary(context.Background(), server.URL, manifest)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(staged)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, binary) {
		t.Fatal("staged update binary mismatch")
	}
	if len(paths) != 2 || paths[0] != "/api/agent/manifest" || paths[1] != "/downloads/agent/themis-agent.exe" {
		t.Fatalf("update paths=%v", paths)
	}
}
