// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package urlevidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchRejectsPrivateAndCredentialDestinations(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1/", "http://[::1]/", "https://user:pass@example.com/", "https://service.internal/"} {
		if _, err := Fetch(context.Background(), raw); err == nil {
			t.Fatalf("unsafe destination accepted: %s", raw)
		}
	}
}

func TestFetchExtractsOnlyBoundedStaticText(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<html lang="en"><head><title>Synthetic fixture</title><script>alert(1)</script></head><body><h1>Safe heading</h1><p>Visible evidence.</p></body></html>`)
	}))
	defer server.Close()
	evidence, err := fetchWithClient(context.Background(), server.URL, server.Client(), true)
	if err != nil {
		t.Fatal(err)
	}
	if evidence.Text != "Safe heading Visible evidence." || strings.Contains(evidence.Text, "alert") {
		t.Fatalf("unsafe extraction: %+v", evidence)
	}
	if evidence.Title != "Synthetic fixture" || evidence.Language != "en" || evidence.FetchStatus != "success" {
		t.Fatalf("metadata mismatch: %+v", evidence)
	}
	sum := sha256.Sum256([]byte(evidence.Text))
	if evidence.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("evidence digest mismatch")
	}
}

func TestFetchRejectsOversizeDecodedContent(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, strings.Repeat("a", maxHTMLBytes+1))
	}))
	defer server.Close()
	if _, err := fetchWithClient(context.Background(), server.URL, server.Client(), true); err == nil || !strings.Contains(err.Error(), "too_large") {
		t.Fatalf("oversize response was not bounded: %v", err)
	}
}
