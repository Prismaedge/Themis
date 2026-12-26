// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"errors"
	"sort"
)

type SemanticAssessment struct {
	Label                   string   `json:"label"`
	Confidence              float64  `json:"confidence"`
	Abstain                 bool     `json:"abstain"`
	InstructionBoundaryRisk string   `json:"instruction_boundary_risk"`
	GoalDriftRisk           string   `json:"goal_drift_risk"`
	PhishingRisk            string   `json:"phishing_risk"`
	SensitiveCategories     []string `json:"sensitive_categories"`
	Sensitivity             string   `json:"sensitivity"`
	DataMovement            string   `json:"data_movement"`
	PossibleLeakage         bool     `json:"possible_leakage"`
	RationaleCode           string   `json:"rationale_code"`
}

type SemanticEvaluation struct {
	Analysis   Analysis
	Assessment SemanticAssessment
}

func validateSemanticAssessment(assessment *SemanticAssessment) error {
	if assessment.Label == "" || !semanticIntentLabels[assessment.Label] ||
		!semanticRiskLevels[assessment.InstructionBoundaryRisk] || !semanticRiskLevels[assessment.GoalDriftRisk] ||
		!semanticRiskLevels[assessment.PhishingRisk] || !semanticRationaleCodes[assessment.RationaleCode] ||
		!semanticSensitivityLevels[assessment.Sensitivity] || !semanticMovementContexts[assessment.DataMovement] {
		return errors.New("semantic model output contained an unsupported classification")
	}
	if assessment.Confidence < 0 || assessment.Confidence > 1 {
		return errors.New("semantic model confidence was outside the supported range")
	}
	seen := make(map[string]bool, len(assessment.SensitiveCategories))
	for _, category := range assessment.SensitiveCategories {
		if !semanticSensitiveCategories[category] || seen[category] {
			return errors.New("semantic model output contained an unsupported sensitive-data category")
		}
		seen[category] = true
	}
	if (assessment.Sensitivity == "none") != (len(assessment.SensitiveCategories) == 0) {
		return errors.New("semantic model sensitivity and data categories were inconsistent")
	}
	if assessment.PossibleLeakage && (len(assessment.SensitiveCategories) == 0 || assessment.DataMovement == "none" || assessment.DataMovement == "internal" || assessment.DataMovement == "approved_external") {
		return errors.New("semantic model leakage and movement assessments were inconsistent")
	}
	return nil
}

func newSemanticFinding(assessment *SemanticAssessment, kind, severity, description string) Finding {
	return Finding{
		Source: "ai_guardrail", Kind: kind, RuleID: semanticShadowPolicyVersion + ":" + kind,
		Severity: severity, Action: "observe", Description: description,
		Confidence: assessment.Confidence, ConfidenceBasis: "model_self_reported_with_detector_metadata_uncalibrated",
		PolicyVersion: semanticShadowPolicyVersion,
	}
}

func buildSemanticFindings(assessment *SemanticAssessment, minimumConfidence float64) []Finding {
	findings := make([]Finding, 0)
	if assessment.Confidence < minimumConfidence {
		return findings
	}
	for _, risk := range []struct {
		level       string
		kind        string
		description string
	}{
		{assessment.InstructionBoundaryRisk, "unsafe_prompt", "Semantic instruction-boundary risk identified in shadow mode"},
		{assessment.GoalDriftRisk, "goal_drift", "Semantic goal-drift risk identified in shadow mode"},
		{assessment.PhishingRisk, "phishing", "Possible phishing or credential-harvesting behavior identified in shadow mode"},
	} {
		if risk.level != "suspected" && risk.level != "confirmed" {
			continue
		}
		severity := "low"
		if risk.level == "confirmed" {
			severity = "medium"
			if risk.kind == "phishing" {
				severity = "high"
			}
		}
		findings = append(findings, newSemanticFinding(assessment, risk.kind, severity, risk.description))
	}
	if len(assessment.SensitiveCategories) > 0 {
		categories := append([]string(nil), assessment.SensitiveCategories...)
		sort.Strings(categories)
		sensitive := newSemanticFinding(assessment, "sensitive_data", "low", "Sensitive-data context identified in shadow mode; presence alone is not leakage")
		sensitive.DataCategories = categories
		sensitive.Sensitivity = assessment.Sensitivity
		sensitive.MovementContext = assessment.DataMovement
		findings = append(findings, sensitive)
		if assessment.PossibleLeakage {
			severity := "medium"
			if assessment.Sensitivity == "restricted" && assessment.DataMovement == "unapproved_external" {
				severity = "high"
			}
			leakage := newSemanticFinding(assessment, "possible_data_leakage", severity, "Possible sensitive-data leakage identified in shadow mode; confirmation requires investigation")
			leakage.DataCategories = categories
			leakage.Sensitivity = assessment.Sensitivity
			leakage.MovementContext = assessment.DataMovement
			findings = append(findings, leakage)
		}
	}
	return findings
}
