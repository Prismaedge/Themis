// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package urlfeed

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestControlValidationAndPersistence(t *testing.T) {
	store := testStore(t)
	config := DefaultControlConfig()
	if config.UT1.URL != "https://heimdall2.ut-capitole.fr/blacklists/download/blacklists.tar.gz" {
		t.Fatalf("UT1 default must use the direct HTTPS download, got %s", config.UT1.URL)
	}
	if _, err := NormalizeControlConfig(config); err != nil {
		t.Fatal(err)
	}
	config.UpdateEnabled = true
	config.UT1.IntervalHours = 12
	if err := store.SetControl(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.GetControl(context.Background())
	if err != nil || !loaded.UpdateEnabled || loaded.UT1.IntervalHours != 12 {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	config.UT1.IntervalHours = 0
	if err := store.SetControl(context.Background(), config); err == nil {
		t.Fatal("zero update interval accepted")
	}
	config = DefaultControlConfig()
	config.UT1.URL = "http://example.com/blacklists.tar.gz"
	if _, err := NormalizeControlConfig(config); err == nil {
		t.Fatal("non-loopback plaintext source accepted")
	}
}

func TestControllerRunsEnabledManagedSourcesOnce(t *testing.T) {
	store := testStore(t)
	archive := syntheticUT1Archive(t)
	ut1Calls := 0
	ut1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { ut1Calls++; _, _ = w.Write(archive) }))
	defer ut1.Close()
	phishData := []byte("phish.example\n")
	digest := sha256.Sum256(phishData)
	phishCalls := 0
	phishing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/checksum" {
			_, _ = w.Write([]byte(hex.EncodeToString(digest[:])))
			return
		}
		phishCalls++
		_, _ = w.Write(phishData)
	}))
	defer phishing.Close()
	config := DefaultControlConfig()
	config.UpdateEnabled = true
	config.UT1.URL = ut1.URL
	config.PhishingDomains.URL = phishing.URL + "/feed"
	config.PhishingDomains.ChecksumURL = phishing.URL + "/checksum"
	config.PhishingLinks.Enabled = false
	if err := store.SetControl(context.Background(), config); err != nil {
		t.Fatal(err)
	}
	runner := &controller{lastAttempt: make(map[string]time.Time)}
	for range 2 {
		if err := runner.run(context.Background(), store, &FeedClient{}); err != nil {
			t.Fatal(err)
		}
	}
	if ut1Calls != 1 || phishCalls != 1 {
		t.Fatalf("unexpected updates: UT1=%d phishing=%d", ut1Calls, phishCalls)
	}
	if got := categoriesFor(t, store, "https://betting.example/"); got[0] != "gambling" {
		t.Fatalf("UT1 categories=%v", got)
	}
	if got := categoriesFor(t, store, "https://phish.example/"); got[0] != "phishing" {
		t.Fatalf("phishing categories=%v", got)
	}
}

func TestAuthenticatedControlAPI(t *testing.T) {
	store := testStore(t)
	handler, err := NewHandler(store, "test-provider-token")
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	config := DefaultControlConfig()
	config.UT1.IntervalHours = 48
	body, _ := json.Marshal(config)
	request, _ := http.NewRequest(http.MethodPut, server.URL+"/v1/config", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-provider-token")
	request.Header.Set("Content-Type", "application/json")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("PUT status=%d", response.StatusCode)
	}
	loaded, err := store.GetControl(context.Background())
	if err != nil || loaded.UT1.IntervalHours != 48 {
		t.Fatalf("loaded=%+v err=%v", loaded, err)
	}
	bad := DefaultControlConfig()
	bad.UT1.IntervalHours = 0
	body, _ = json.Marshal(bad)
	request, _ = http.NewRequest(http.MethodPut, server.URL+"/v1/config", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-provider-token")
	response, err = server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid PUT status=%d", response.StatusCode)
	}
}
