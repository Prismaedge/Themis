// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package urlfeed

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "verdict.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func putSource(t *testing.T, store *Store, name string, categories map[string]string, urls map[string]string) {
	t.Helper()
	err := store.ReplaceSource(context.Background(), SourceUpdate{Name: name, Version: "v1", License: "MIT", Write: func(ctx context.Context, inserter *Inserter) error {
		for host, category := range categories {
			if err := inserter.AddCategory(ctx, host, category); err != nil {
				return err
			}
		}
		for rawURL, category := range urls {
			if err := inserter.AddURL(ctx, rawURL, category); err != nil {
				return err
			}
		}
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func categoriesFor(t *testing.T, store *Store, rawURL string) []string {
	t.Helper()
	verdict, err := store.Lookup(context.Background(), rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Provider != "themis-open-verdict" || verdict.ExpiresAt.Before(time.Now()) {
		t.Fatalf("verdict metadata=%+v", verdict)
	}
	return verdict.Categories
}

func TestStoreCategoryAndExactURLMatching(t *testing.T) {
	store := testStore(t)
	putSource(t, store, "synthetic", map[string]string{"Example.COM": "gambling", "adult.example": "adult"}, map[string]string{"https://links.example/path?q=1": "phishing"})
	if got := categoriesFor(t, store, "https://sub.example.com/"); len(got) != 1 || got[0] != "gambling" {
		t.Fatalf("parent-domain categories=%v", got)
	}
	if got := categoriesFor(t, store, "https://sub.example.com:8443/"); len(got) != 1 || got[0] != "gambling" {
		t.Fatalf("host-with-port categories=%v", got)
	}
	if got := categoriesFor(t, store, "https://adult.example/"); len(got) != 1 || got[0] != "adult_content" {
		t.Fatalf("alias categories=%v", got)
	}
	if got := categoriesFor(t, store, "https://links.example/path?q=1"); len(got) != 1 || got[0] != "phishing" {
		t.Fatalf("URL IOC categories=%v", got)
	}
	if got := categoriesFor(t, store, "https://links.example/other"); len(got) != 1 || got[0] != "unknown" {
		t.Fatalf("unmatched URL categories=%v", got)
	}
	if got := categoriesFor(t, store, "https://com/"); len(got) != 1 || got[0] != "unknown" {
		t.Fatalf("public suffix incorrectly matched=%v", got)
	}
}

func TestFailedOrEmptyReplacementPreservesWorkingData(t *testing.T) {
	store := testStore(t)
	putSource(t, store, "synthetic", map[string]string{"known.example": "phishing"}, nil)
	if err := store.ReplaceSource(context.Background(), SourceUpdate{Name: "synthetic", Version: "v2", License: "MIT", Write: func(context.Context, *Inserter) error { return nil }}); err == nil {
		t.Fatal("empty replacement was accepted")
	}
	if got := categoriesFor(t, store, "https://known.example/"); len(got) != 1 || got[0] != "phishing" {
		t.Fatalf("working data was lost=%v", got)
	}
	putSource(t, store, "synthetic", map[string]string{"new.example": "malware"}, nil)
	if got := categoriesFor(t, store, "https://known.example/"); got[0] != "unknown" {
		t.Fatalf("retired source entry remains=%v", got)
	}
}

func TestAuthenticatedVerdictHTTPBoundary(t *testing.T) {
	store := testStore(t)
	putSource(t, store, "synthetic", map[string]string{"known.example": "gambling"}, nil)
	handler, err := NewHandler(store, "test-provider-token")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	response, err := server.Client().Post(server.URL+"/v1/verdict", "application/json", bytes.NewBufferString(`{"url":"https://known.example/"}`))
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", response.StatusCode)
	}
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/verdict", bytes.NewBufferString(`{"url":"https://known.example/"}`))
	request.Header.Set("Authorization", "Bearer test-provider-token")
	request.Header.Set("Content-Type", "application/json")
	response, err = server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var verdict map[string]any
	if err := json.NewDecoder(response.Body).Decode(&verdict); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || verdict["provider"] != "themis-open-verdict" {
		t.Fatalf("response=%d verdict=%v", response.StatusCode, verdict)
	}
	statusRequest, _ := http.NewRequest(http.MethodGet, server.URL+"/v1/status", nil)
	statusRequest.Header.Set("Authorization", "Bearer test-provider-token")
	statusResponse, err := server.Client().Do(statusRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer statusResponse.Body.Close()
	if statusResponse.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", statusResponse.StatusCode)
	}
}

func syntheticUT1Archive(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	entries := map[string]string{
		"blacklists/adult/domains":            "adult.example\n",
		"blacklists/bank/domains":             "valid-bank.example\nw-w-i-s-.com\n",
		"blacklists/gambling/domains":         "betting.example\n",
		"blacklists/drogue/domains":           "drugs.example\n",
		"blacklists/sexual_education/domains": "sex-ed.example\n",
		"blacklists/publicite/urls":           "ads.example/banner\n",
		"blacklists/examen_pix/domains":       "must-not-import.example\n",
		"blacklists/../outside/domains":       "ignored.example\n",
	}
	for name, content := range entries {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestUT1ArchiveImportAndTaxonomyMapping(t *testing.T) {
	store := testStore(t)
	archive := syntheticUT1Archive(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) }))
	defer server.Close()
	if err := ImportUT1(context.Background(), store, &FeedClient{}, server.URL); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"https://adult.example/":           "adult_content",
		"https://valid-bank.example/":      "finance",
		"https://betting.example/":         "gambling",
		"https://drugs.example/":           "drugs",
		"https://sex-ed.example/":          "health",
		"https://ads.example/banner":       "advertising",
		"https://must-not-import.example/": "unknown",
		"https://ignored.example/":         "unknown",
	}
	for rawURL, expected := range cases {
		got := categoriesFor(t, store, rawURL)
		if len(got) != 1 || got[0] != expected {
			t.Errorf("%s categories=%v, want %s", rawURL, got, expected)
		}
	}
	status, err := store.Status(context.Background())
	if err != nil || len(status) != 1 || status[0].Name != "ut1" || status[0].EntryCount != 6 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestUT1RejectsExcessiveInvalidEntries(t *testing.T) {
	var buffer bytes.Buffer
	compressed := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(compressed)
	content := "valid-bank.example\n" + strings.Repeat("invalid_host.example\n", 10001)
	if err := archive.WriteHeader(&tar.Header{Name: "blacklists/bank/domains", Mode: 0600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := archive.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(buffer.Bytes()) }))
	defer server.Close()
	if err := ImportUT1(context.Background(), testStore(t), &FeedClient{}, server.URL); err == nil {
		t.Fatal("a feed exceeding the invalid-entry bound was accepted")
	}
}

func TestVerifiedPhishingFeedAndChecksumRollback(t *testing.T) {
	store := testStore(t)
	data := []byte("phish.example\n")
	digest := sha256.Sum256(data)
	checksum := hex.EncodeToString(digest[:])
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/checksum" {
			_, _ = w.Write([]byte(checksum + "  phishing-domains-ACTIVE.txt\n"))
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	feed := TextFeed{Name: "phishing-database-domains", URL: server.URL + "/feed", ChecksumURL: server.URL + "/checksum", Kind: "domain", License: "MIT — Phishing.Database"}
	if err := ImportTextFeed(context.Background(), store, &FeedClient{}, feed); err != nil {
		t.Fatal(err)
	}
	if got := categoriesFor(t, store, "https://login.phish.example/"); len(got) != 1 || got[0] != "phishing" {
		t.Fatalf("phishing categories=%v", got)
	}
	feed.ExpectedSHA256 = checksum
	if err := ImportTextFeed(context.Background(), store, &FeedClient{}, feed); err != nil {
		t.Fatal(err)
	}
	feed.ExpectedSHA256 = string(bytes.Repeat([]byte{'0'}, 64))
	if err := ImportTextFeed(context.Background(), store, &FeedClient{}, feed); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
	if got := categoriesFor(t, store, "https://phish.example/"); len(got) != 1 || got[0] != "phishing" {
		t.Fatalf("checksum failure erased working data=%v", got)
	}
}
