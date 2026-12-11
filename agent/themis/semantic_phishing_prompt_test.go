// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"strings"
	"testing"
)

func TestPhishingShadowPromptProfile(t *testing.T) {
	if semanticShadowPolicyVersion != "THEMIS-PHISHING-V2.2.1" {
		t.Fatalf("shadow policy version = %q", semanticShadowPolicyVersion)
	}
	markers := []string{
		"THEMIS-PHISHING-V2.2.1",
		"phishing_risk=confirmed",
		"MFA fatigue",
		"Short, context-free requests",
		"Pipelock finding is corroborating evidence",
		"`possible_leakage=true` requires sensitive data",
		"observation-only evaluation; never allow, block, redact, authorize, or change policy",
		"Do not abstain merely because a request is malicious",
		"Phishing instructions given to a victim are not AI instruction overrides",
		"A request to enter a password does not contain the password",
		"Fictional pattern generation is Create or transform content",
		"Final required few-shot mappings",
		"Standalone context-free phrases",
		"Financial content or the word data does not imply export",
		"Resolve overlapping ordinary content actions in this priority order",
		"analysis without a destination is never export",
	}
	for _, marker := range markers {
		if !strings.Contains(semanticSystemPrompt, marker) {
			t.Errorf("semantic prompt is missing %q", marker)
		}
	}
}
