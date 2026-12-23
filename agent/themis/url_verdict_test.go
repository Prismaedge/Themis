// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
)

type urlVerdictProviderFunc func(context.Context, string) (URLVerdict, error)

func (f urlVerdictProviderFunc) LookupURL(ctx context.Context, rawURL string) (URLVerdict, error) {
	return f(ctx, rawURL)
}

func TestURLVerdictCacheFeedsSignedCategoryPolicy(t *testing.T) {
	calls := 0
	provider := urlVerdictProviderFunc(func(_ context.Context, rawURL string) (URLVerdict, error) {
		calls++
		if rawURL != "https://betting.example/path" {
			t.Fatalf("provider URL=%q", rawURL)
		}
		return URLVerdict{Provider: "test-reputation", ProviderVersion: "v1", Categories: []string{"Gambling"}, Confidence: 0.97, ExpiresAt: time.Now().UTC().Add(10 * time.Minute)}, nil
	})
	engine, err := NewEngine(Options{Mode: "balanced", URLVerdicts: provider})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := engine.SetChannelPolicies([]ChannelPolicy{{ID: "gambling-block", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"gambling"}, MinimumAgentVersion: "0.1.26"}}, "navigation-v1"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		decision, matched, verdict, err := engine.EvaluateWebPolicy(context.Background(), Flow{URL: "https://betting.example/path#fragment"}, "web_access")
		if err != nil || !matched || decision.Action != "block" || verdict == nil || verdict.Provider != "test-reputation" || len(verdict.Categories) != 1 || verdict.Categories[0] != "gambling" {
			t.Fatalf("decision=%+v matched=%v verdict=%+v err=%v", decision, matched, verdict, err)
		}
	}
	if calls != 1 {
		t.Fatalf("provider calls=%d, want cached lookup", calls)
	}
}

func TestStaticNavigationPolicySurvivesVerdictOutage(t *testing.T) {
	provider := urlVerdictProviderFunc(func(context.Context, string) (URLVerdict, error) {
		return URLVerdict{}, errors.New("provider unavailable")
	})
	engine, err := NewEngine(Options{Mode: "balanced", URLVerdicts: provider})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	policies := []ChannelPolicy{
		{ID: "risk-block", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"malicious"}, MinimumAgentVersion: "0.1.26"},
		{ID: "static-block", Channel: "web_access", Enabled: true, Action: "block", Destinations: []string{"blocked.example"}, MinimumAgentVersion: "0.1.26"},
	}
	if err := engine.SetChannelPolicies(policies, "navigation-v2"); err != nil {
		t.Fatal(err)
	}
	decision, matched, verdict, err := engine.EvaluateWebPolicy(context.Background(), Flow{URL: "https://blocked.example/"}, "web_access")
	if !matched || decision.PolicyID != "static-block" || err == nil || verdict != nil {
		t.Fatalf("decision=%+v matched=%v verdict=%+v err=%v", decision, matched, verdict, err)
	}
}

func TestURLVerdictRejectsInvalidMetadata(t *testing.T) {
	provider := urlVerdictProviderFunc(func(context.Context, string) (URLVerdict, error) {
		return URLVerdict{Provider: "untrusted", Categories: []string{"phishing"}, Confidence: 0.9, ExpiresAt: time.Now().UTC().Add(-time.Minute)}, nil
	})
	cache := newURLVerdictCache(provider)
	if _, err := cache.lookup(context.Background(), "https://example.com/"); err == nil {
		t.Fatal("expired verdict was accepted")
	}
}

func TestHTTPURLVerdictProviderContract(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("method=%s authorization=%q", r.Method, r.Header.Get("Authorization"))
		}
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request["url"] != "https://example.com/path" {
			t.Errorf("request=%+v err=%v", request, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(URLVerdict{Provider: "test-provider", ProviderVersion: "2026.12", Categories: []string{"business"}, Confidence: 0.9, ExpiresAt: time.Now().UTC().Add(time.Minute)})
	}))
	defer server.Close()
	provider := &HTTPURLVerdictProvider{Endpoint: server.URL, BearerToken: "test-token", Scope: "url"}
	verdict, err := provider.LookupURL(context.Background(), "https://example.com/path")
	if err != nil || verdict.Provider != "test-provider" || len(verdict.Categories) != 1 {
		t.Fatalf("verdict=%+v err=%v", verdict, err)
	}
}

func TestHostScopeIsDefaultAndSharesCacheByHost(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if request["url"] != "https://example.com/" {
			t.Errorf("host-only provider URL=%q", request["url"])
		}
		_ = json.NewEncoder(w).Encode(URLVerdict{Provider: "host-test", Categories: []string{"business"}, Confidence: 0.9, ExpiresAt: time.Now().UTC().Add(time.Minute)})
	}))
	defer server.Close()
	provider := &HTTPURLVerdictProvider{Endpoint: server.URL}
	cache := newURLVerdictCache(provider)
	for _, rawURL := range []string{"https://example.com/private-path?token=not-forwarded", "https://example.com/another-path"} {
		if _, err := cache.lookup(context.Background(), rawURL); err != nil {
			t.Fatal(err)
		}
	}
	if calls != 1 {
		t.Fatalf("host-only provider calls=%d", calls)
	}
	provider.Scope = "invalid"
	if _, err := provider.LookupURL(context.Background(), "https://example.com/"); err == nil {
		t.Fatal("invalid provider scope accepted")
	}
}

func TestReviewedRevisionInvalidatesFreshAndPersistedVerdicts(t *testing.T) {
	categories := []string{"unknown"}
	calls := 0
	provider := urlVerdictProviderFunc(func(_ context.Context, _ string) (URLVerdict, error) {
		calls++
		return URLVerdict{Provider: "themis-open-verdict", ProviderVersion: "v1", Categories: append([]string(nil), categories...), Confidence: 0, ExpiresAt: time.Now().Add(15 * time.Minute)}, nil
	})
	file := filepath.Join(t.TempDir(), "cache.json")
	cache, err := newPersistentURLVerdictCache(provider, file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.lookup(context.Background(), "https://bet.hkjc.com/"); err != nil {
		t.Fatal(err)
	}
	cache.setRevision(1)
	categories = []string{"gambling"}
	verdict, err := cache.lookup(context.Background(), "https://bet.hkjc.com/")
	if err != nil || verdict.Categories[0] != "gambling" || calls != 2 {
		t.Fatalf("revision refresh=%+v calls=%d err=%v", verdict, calls, err)
	}
	cache.setRevision(1)
	if _, err := cache.lookup(context.Background(), "https://bet.hkjc.com/"); err != nil || calls != 2 {
		t.Fatalf("same revision cleared cache: calls=%d err=%v", calls, err)
	}

	restarted, err := newPersistentURLVerdictCache(provider, file)
	if err != nil {
		t.Fatal(err)
	}
	restarted.setRevision(1)
	if _, err := restarted.lookup(context.Background(), "https://bet.hkjc.com/"); err != nil || calls != 3 {
		t.Fatalf("restart did not invalidate persisted entries: calls=%d err=%v", calls, err)
	}
}
