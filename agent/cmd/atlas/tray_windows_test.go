// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"strings"
	"testing"
)

func TestManagementHealthURL(t *testing.T) {
	got := managementHealthURL("http://127.0.0.1:8787/api/events?tenant=local#events")
	if got != "http://127.0.0.1:8787/api/health" {
		t.Fatalf("management health URL = %q", got)
	}
	if host := managementHost("https://management.example.com/api/events"); host != "management.example.com" {
		t.Fatalf("management host = %q", host)
	}
}

func TestShortPolicyHash(t *testing.T) {
	hash := "sha256:0123456789abcdef0123456789abcdef"
	got := shortPolicyHash(hash)
	if !strings.HasPrefix(got, "sha256:0123456789abcdef") || !strings.HasSuffix(got, "…") {
		t.Fatalf("short policy hash = %q", got)
	}
}
