// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestPolicyErrorRetainsDiagnosticButRedactsCredential(t *testing.T) {
	secret := "github_pat_this_value_must_not_be_logged_123456"
	err := fmt.Errorf("validate tls_interception: Bearer %s", secret)
	got := safePolicyError(err)
	if !strings.Contains(got, "tls_interception") {
		t.Fatalf("diagnostic was removed: %q", got)
	}
	if strings.Contains(got, secret) {
		t.Fatalf("credential leaked: %q", got)
	}
}
