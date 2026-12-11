// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestSignedPolicyIntegration(t *testing.T) {
	managementURL := os.Getenv("THEMIS_UPDATE_TEST_URL")
	keyPath := os.Getenv("THEMIS_UPDATE_TEST_KEY")
	if managementURL == "" || keyPath == "" {
		t.Skip("integration endpoint not configured")
	}
	publicKey, err := readUpdatePublicKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	if err := syncSignedPolicies(t.Context(), engine, &browserMediator{}, managementURL, publicKey); err != nil {
		t.Fatal(err)
	}
	if engine.PolicyHash() == "" {
		t.Fatal("signed policy version was not applied")
	}
}
