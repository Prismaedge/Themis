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

func TestFetchReportsUpstreamForbidden(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "access denied")
	}))
	defer server.Close()
	if _, err := fetchWithClient(context.Background(), server.URL, server.Client(), true); err == nil || err.Error() != "fetch_forbidden" {
		t.Fatalf("upstream HTTP 403 error = %v", err)
	}
}

func TestNormalizeHTMLLimit(t *testing.T) {
	for _, value := range []int{0, maxHTMLBytes, 262144, 2097152} {
		limit, err := normalizeHTMLLimit(value)
		if err != nil {
			t.Fatalf("valid HTML limit %d rejected: %v", value, err)
		}
		if value == 0 && limit != maxHTMLBytes {
			t.Fatalf("default HTML limit = %d", limit)
		}
		if value != 0 && limit != value {
			t.Fatalf("HTML limit = %d, want %d", limit, value)
		}
	}
	for _, value := range []int{-1, 262143, 2097153} {
		if _, err := normalizeHTMLLimit(value); err == nil {
			t.Fatalf("invalid HTML limit %d accepted", value)
		}
	}
}

func TestFetchWithSCMPShapedHTMLLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><body>`+strings.Repeat("a", maxHTMLBytes+4096)+`</body></html>`)
	}))
	defer server.Close()
	if _, err := fetchWithClientLimit(context.Background(), server.URL, server.Client(), true, maxHTMLBytes); err == nil || !strings.Contains(err.Error(), "too_large") {
		t.Fatalf("default limit did not reject SCMP-shaped response: %v", err)
	}
	evidence, err := fetchWithClientLimit(context.Background(), server.URL, server.Client(), true, 2097152)
	if err != nil {
		t.Fatalf("2 MiB limit rejected SCMP-shaped response: %v", err)
	}
	if len(evidence.Text) > maxTextBytes || !evidence.Truncated {
		t.Fatalf("extracted text was not bounded: bytes=%d truncated=%v", len(evidence.Text), evidence.Truncated)
	}
}

func TestFetchTextBudgetFitsModelContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><body>`+strings.Repeat("a", 32768)+`</body></html>`)
	}))
	defer server.Close()
	evidence, err := fetchWithClient(context.Background(), server.URL, server.Client(), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence.Text) != 2048 || !evidence.Truncated {
		t.Fatalf("model evidence budget = %d bytes, truncated=%v", len(evidence.Text), evidence.Truncated)
	}
	sum := sha256.Sum256([]byte(evidence.Text))
	if evidence.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("truncated evidence digest mismatch")
	}
}
