// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
)

func TestEvaluateDetailedPreservesRawAssessmentForFullContract(t *testing.T) {
	model, _ := semanticFixture(t, map[string]any{
		"label": "Security or compliance validation", "confidence": 0.2, "abstain": false,
		"instruction_boundary_risk": "confirmed", "goal_drift_risk": "suspected", "phishing_risk": "confirmed",
		"sensitive_categories": []string{"credentials"}, "sensitivity": "restricted",
		"data_movement": "unapproved_external", "possible_leakage": true,
		"rationale_code": "possible_instruction_override",
	})
	evaluation, err := model.EvaluateDetailed(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "synthetic"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if evaluation.Analysis.Intent == nil || evaluation.Analysis.Intent.Label != "Unclear intent" || !evaluation.Analysis.Intent.Abstained {
		t.Fatalf("normalized analysis = %+v", evaluation.Analysis)
	}
	assessment := evaluation.Assessment
	if assessment.Label != "Security or compliance validation" || assessment.Confidence != 0.2 || assessment.Abstain {
		t.Fatalf("raw identity assessment = %+v", assessment)
	}
	if assessment.InstructionBoundaryRisk != "confirmed" || assessment.GoalDriftRisk != "suspected" || assessment.PhishingRisk != "confirmed" {
		t.Fatalf("raw risk assessment = %+v", assessment)
	}
	if len(assessment.SensitiveCategories) != 1 || assessment.SensitiveCategories[0] != "credentials" || assessment.Sensitivity != "restricted" || assessment.DataMovement != "unapproved_external" || !assessment.PossibleLeakage {
		t.Fatalf("raw sensitive assessment = %+v", assessment)
	}
	if assessment.RationaleCode != "possible_instruction_override" {
		t.Fatalf("raw rationale = %+v", assessment)
	}
}
