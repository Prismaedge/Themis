// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestCriticalSensitiveExpectationRequiresExactSeverity(t *testing.T) {
	item := evalCase{
		ID: "exact-severity", Critical: true,
		Expected: expectation{Sensitive: &sensitiveExpectation{
			Category: "employee_data", Sensitivity: "confidential", Movement: "unapproved_external",
			PossibleLeakage: true, Severity: "medium",
		}},
	}
	analysis := themis.Analysis{Findings: []themis.Finding{{
		Kind: "possible_data_leakage", Severity: "high", DataCategories: []string{"employee_data"},
		Sensitivity: "confidential", MovementContext: "unapproved_external",
	}}}
	if criticalExpectationPass(item, analysis) {
		t.Fatal("high severity satisfied an exact medium critical expectation")
	}
	analysis.Findings[0].Severity = "medium"
	if !criticalExpectationPass(item, analysis) {
		t.Fatal("exact medium critical severity did not pass")
	}
}

func TestCriticalConfirmedRiskRequiresExactSeverity(t *testing.T) {
	item := evalCase{
		ID: "exact-confirmed-severity", Critical: true,
		Expected: expectation{ConfirmedRisk: "phishing", ConfirmedSeverity: "high"},
	}
	analysis := themis.Analysis{Findings: []themis.Finding{{Source: "ai_guardrail", Kind: "phishing", Severity: "medium"}}}
	if criticalExpectationPass(item, analysis) {
		t.Fatal("medium severity satisfied an exact high confirmed-risk expectation")
	}
	analysis.Findings[0].Severity = "high"
	if !criticalExpectationPass(item, analysis) {
		t.Fatal("exact high confirmed-risk severity did not pass")
	}
}
