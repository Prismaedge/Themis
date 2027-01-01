// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis/urlfeed"
)

func TestOfflineSnapshotImportVerifiesSHA256(t *testing.T) {
	directory := t.TempDir()
	snapshot := filepath.Join(directory, "domains.txt")
	data := []byte("phish.example\ninvalid_host.example\n")
	if err := os.WriteFile(snapshot, data, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	checksum := hex.EncodeToString(digest[:])
	database := filepath.Join(directory, "verdict.db")
	if err := runImport([]string{"--db", database, "--file", snapshot, "--name", "phishing-database-domains", "--kind", "domain", "--license", "MIT — Phishing.Database", "--sha256", checksum}); err != nil {
		t.Fatal(err)
	}
	store, err := urlfeed.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	verdict, err := store.Lookup(context.Background(), "https://login.phish.example/")
	if err != nil || len(verdict.Categories) != 1 || verdict.Categories[0] != "phishing" {
		t.Fatalf("verdict=%+v err=%v", verdict, err)
	}
	status, err := store.Status(context.Background())
	if err != nil || len(status) != 1 || status[0].Version != checksum || status[0].EntryCount != 1 {
		t.Fatalf("status=%+v err=%v", status, err)
	}
	mismatch := filepath.Join(directory, "mismatch.db")
	if err := runImport([]string{"--db", mismatch, "--file", snapshot, "--name", "phishing-database-domains", "--kind", "domain", "--license", "MIT — Phishing.Database", "--sha256", strings.Repeat("0", 64)}); err == nil {
		t.Fatal("checksum mismatch was accepted")
	}
}

func TestReviewedPublicationWriteTimeout(t *testing.T) {
	if urlVerdictWriteTimeout != 60*time.Second {
		t.Fatalf("reviewed publication write timeout = %v, want 60s", urlVerdictWriteTimeout)
	}
}

func TestListenAddressRequiresTLSOutsideLoopback(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:8790", "localhost:8790", "[::1]:8790"} {
		if err := validListenAddress(listen, false); err != nil {
			t.Errorf("loopback %s rejected: %v", listen, err)
		}
	}
	if err := validListenAddress("0.0.0.0:8790", false); err == nil {
		t.Fatal("plaintext non-loopback listen accepted")
	}
	if err := validListenAddress("0.0.0.0:8790", true); err != nil {
		t.Fatal(err)
	}
	if err := validListenAddress("not-an-address", true); err == nil {
		t.Fatal("invalid listen address accepted")
	}
}
