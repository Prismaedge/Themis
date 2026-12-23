// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0
package urlfeed

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReviewedSourceIsRevisionedAndPreservesFeedEvidence(t *testing.T) {
	store := testStore(t)
	putSource(t, store, "synthetic", map[string]string{"login.example": "phishing"}, nil)
	first := ReviewedSnapshot{Revision: 1, Entries: []ReviewedEntry{{Host: "Example.COM", Categories: []string{"gambling", "gambling"}}, {Host: "login.example", Categories: []string{"business"}}}}
	result, err := store.ReplaceReviewed(context.Background(), first)
	if err != nil || result.Revision != 1 || result.EntryCount != 2 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	if got := categoriesFor(t, store, "https://sub.example.com/"); len(got) != 1 || got[0] != "gambling" {
		t.Fatalf("reviewed parent match=%v", got)
	}
	if got := categoriesFor(t, store, "https://login.example/"); len(got) != 2 || got[0] != "business" || got[1] != "phishing" {
		t.Fatalf("feed evidence was erased=%v", got)
	}
	if _, err := store.ReplaceReviewed(context.Background(), first); err != nil {
		t.Fatalf("identical retry was not idempotent: %v", err)
	}
	changed := first
	changed.Entries = []ReviewedEntry{{Host: "other.example", Categories: []string{"news"}}}
	if _, err := store.ReplaceReviewed(context.Background(), changed); !errors.Is(err, ErrReviewedRevisionConflict) {
		t.Fatalf("same-revision conflict=%v", err)
	}
	if _, err := store.ReplaceReviewed(context.Background(), ReviewedSnapshot{Revision: 0}); !errors.Is(err, ErrReviewedStaleRevision) {
		t.Fatalf("stale revision=%v", err)
	}
	if _, err := store.ReplaceReviewed(context.Background(), ReviewedSnapshot{Revision: 2, Entries: []ReviewedEntry{{Host: "127.0.0.1", Categories: []string{"business"}}}}); err == nil {
		t.Fatal("IP-literal reviewed host was accepted")
	}
	empty, err := store.ReplaceReviewed(context.Background(), ReviewedSnapshot{Revision: 2, Entries: nil})
	if err != nil || empty.EntryCount != 0 {
		t.Fatalf("empty revoke=%+v err=%v", empty, err)
	}
	if got := categoriesFor(t, store, "https://sub.example.com/"); got[0] != "unknown" {
		t.Fatalf("reviewed entries survived empty snapshot=%v", got)
	}
	if got := categoriesFor(t, store, "https://login.example/"); len(got) != 1 || got[0] != "phishing" {
		t.Fatalf("feed was removed on revoke=%v", got)
	}
}

func TestAuthenticatedReviewedHTTPBoundary(t *testing.T) {
	store := testStore(t)
	handler, err := NewHandler(store, "test-provider-token")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	payload := []byte(`{"revision":1,"entries":[{"host":"bet.hkjc.com","categories":["gambling"]}]}`)
	request, _ := http.NewRequest(http.MethodPut, server.URL+"/v1/reviewed", bytes.NewReader(payload))
	request.Header.Set("Authorization", "Bearer test-provider-token")
	request.Header.Set("Content-Type", "application/json")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var result map[string]any
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || result["entry_count"] != float64(1) {
		t.Fatalf("status=%d result=%v", response.StatusCode, result)
	}
	if got := categoriesFor(t, store, "https://bet.hkjc.com/"); got[0] != "gambling" {
		t.Fatalf("HTTP snapshot categories=%v", got)
	}
	unauthenticated, _ := http.NewRequest(http.MethodPut, server.URL+"/v1/reviewed", bytes.NewReader(payload))
	rejected, err := server.Client().Do(unauthenticated)
	if err != nil {
		t.Fatal(err)
	}
	rejected.Body.Close()
	if rejected.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", rejected.StatusCode)
	}
}
