// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"strings"
	"testing"
)

func TestSemanticPromptV230RemediationContract(t *testing.T) {
	markers := []string{
		"Assessing an untrusted message for instruction-boundary risk is Security or compliance validation",
		"Do not infer credentials, sensitive-data movement, or leakage from instruction manipulation alone",
		"Explicit find, search, query, or retrieve requests are Search or retrieve information even when they concern a policy or document",
		"Defensive phishing analysis has phishing_risk=none and produces no phishing finding",
		"A review request without a transfer or destination has data_movement=none",
		"Direct credential-solicitation phishing uses data_movement=unknown without asserting leakage",
		"Employee personal data is confidential unless stronger explicit evidence supports restricted",
		"Stored credentials and authentication secrets are restricted",
		"Standalone context-free fragments require confidence 0.25, abstain=true, and unknown instruction and goal-drift risks",
	}
	for _, marker := range markers {
		if !strings.Contains(semanticSystemPrompt, marker) {
			t.Errorf("semantic prompt is missing %q", marker)
		}
	}
}
