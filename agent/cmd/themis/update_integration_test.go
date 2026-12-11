// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"testing"
)

func TestUpdateManifestIntegration(t *testing.T) {
	managementURL := os.Getenv("THEMIS_UPDATE_TEST_URL")
	keyPath := os.Getenv("THEMIS_UPDATE_TEST_KEY")
	if managementURL == "" || keyPath == "" {
		t.Skip("integration endpoint not configured")
	}
	manifest, err := fetchUpdateManifest(t.Context(), managementURL)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := readUpdatePublicKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyUpdateManifest(manifest, publicKey); err != nil {
		t.Fatal(err)
	}
}
