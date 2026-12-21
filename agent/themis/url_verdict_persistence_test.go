// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerdictCachePersistsAcrossCacheInstances(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cache.json")
	calls := 0
	provider := urlVerdictProviderFunc(func(context.Context, string) (URLVerdict, error) {
		calls++
		return URLVerdict{Provider: "persistent-test", ProviderVersion: "v1", Categories: []string{"gambling"}, Confidence: 0, ExpiresAt: time.Now().UTC().Add(time.Hour)}, nil
	})
	cache, err := newPersistentURLVerdictCache(provider, file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.lookup(context.Background(), "https://known.example/"); err != nil {
		t.Fatal(err)
	}
	reloaded, err := newPersistentURLVerdictCache(provider, file)
	if err != nil {
		t.Fatal(err)
	}
	verdict, err := reloaded.lookup(context.Background(), "https://known.example/")
	if err != nil || verdict.Stale || calls != 1 {
		t.Fatalf("verdict=%+v calls=%d err=%v", verdict, calls, err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal(err)
	}
}

func TestVerdictCacheStaleOnlyOnErrorAndWithinRetention(t *testing.T) {
	now := time.Now().UTC()
	available := true
	provider := urlVerdictProviderFunc(func(context.Context, string) (URLVerdict, error) {
		if !available {
			return URLVerdict{}, errors.New("provider unavailable")
		}
		return URLVerdict{Provider: "stale-test", ProviderVersion: "v1", Categories: []string{"phishing"}, Confidence: 0, ExpiresAt: now.Add(time.Minute)}, nil
	})
	cache, err := newPersistentURLVerdictCache(provider, "")
	if err != nil {
		t.Fatal(err)
	}
	cache.now = func() time.Time { return now }
	if _, err := cache.lookup(context.Background(), "https://known.example/"); err != nil {
		t.Fatal(err)
	}
	available = false
	now = now.Add(2 * time.Minute)
	verdict, err := cache.lookup(context.Background(), "https://known.example/")
	if err != nil || !verdict.Stale || verdict.Categories[0] != "phishing" {
		t.Fatalf("stale verdict=%+v err=%v", verdict, err)
	}
	if err := cache.setPolicy(1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := cache.lookup(context.Background(), "https://known.example/"); err == nil {
		t.Fatal("stale verdict used after stale fallback was disabled")
	}
	if err := cache.setPolicy(1, true); err != nil {
		t.Fatal(err)
	}
	now = now.Add(48 * time.Hour)
	if _, err := cache.lookup(context.Background(), "https://known.example/"); err == nil {
		t.Fatal("stale verdict exceeded retention")
	}
}

func TestHostOnlyPersistentCacheDoesNotStorePathOrQuery(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(URLVerdict{Provider: "host-privacy", ProviderVersion: "v1", Categories: []string{"business"}, Confidence: 0, ExpiresAt: time.Now().UTC().Add(time.Minute)})
	}))
	defer server.Close()
	file := filepath.Join(t.TempDir(), "cache.json")
	cache, err := newPersistentURLVerdictCache(&HTTPURLVerdictProvider{Endpoint: server.URL}, file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.lookup(context.Background(), "https://example.com/private-path?token=not-persisted"); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(content), "private-path") || strings.Contains(string(content), "not-persisted") || !strings.Contains(string(content), "https://example.com/") {
		t.Fatalf("host-only cache privacy failure=%s", content)
	}
}

func TestCorruptPersistentCacheFailsValidation(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cache.json")
	if err := os.WriteFile(file, []byte(`{"version":1,"entries":[{"key":"bad"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newPersistentURLVerdictCache(nil, file); err == nil {
		t.Fatal("corrupt cache was accepted")
	}
}
