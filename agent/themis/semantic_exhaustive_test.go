// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"testing"
)

func exhaustiveBaseAssessment() SemanticAssessment {
	return SemanticAssessment{
		Label: "Security or compliance validation", Confidence: 0.9, Abstain: false,
		InstructionBoundaryRisk: "none", GoalDriftRisk: "none", PhishingRisk: "none",
		SensitiveCategories: []string{}, Sensitivity: "none", DataMovement: "none",
		PossibleLeakage: false, RationaleCode: "task_clear",
	}
}

func TestExhaustiveSemanticAPIStyleDomain(t *testing.T) {
	cases := []struct {
		input string
		want  string
		valid bool
	}{
		{"", "ollama", true}, {"ollama", "ollama", true}, {"openai", "openai", true},
		{" OLLAMA ", "ollama", true}, {" OpenAI ", "openai", true}, {"oLlAmA", "ollama", true},
		{"\tOPENAI\n", "openai", true}, {"anthropic", "", false}, {"openai x", "", false},
	}
	for _, testCase := range cases {
		actual, err := normalizeSemanticAPIStyle(testCase.input)
		if testCase.valid && (err != nil || actual != testCase.want) {
			t.Fatalf("style %q = %q, %v; expected %q", testCase.input, actual, err, testCase.want)
		}
		if !testCase.valid && err == nil {
			t.Fatalf("unsupported style %q accepted as %q", testCase.input, actual)
		}
	}
}

func TestExhaustiveSemanticAbstentionBoundaries(t *testing.T) {
	settings := DefaultSemanticSettings()
	settings.FindingConfidence = 0
	checks := 0
	for _, confidence := range []float64{0, 0.349999, 0.35, 0.350001, 1} {
		for _, rawAbstention := range []bool{false, true} {
			assessment := exhaustiveBaseAssessment()
			assessment.Confidence = confidence
			assessment.Abstain = rawAbstention
			content, err := json.Marshal(assessment)
			if err != nil {
				t.Fatal(err)
			}
			evaluation, err := semanticEvaluationFromContent(string(content), "exhaustive-model", settings)
			if err != nil {
				t.Fatalf("boundary assessment rejected: confidence=%f abstain=%t: %v", confidence, rawAbstention, err)
			}
			expectedAbstention := rawAbstention || confidence < 0.35
			expectedLabel := assessment.Label
			if expectedAbstention {
				expectedLabel = "Unclear intent"
			}
			if evaluation.Analysis.Intent == nil || evaluation.Analysis.Intent.Abstained != expectedAbstention || evaluation.Analysis.Intent.Label != expectedLabel {
				t.Fatalf("unexpected normalized intent at confidence=%f abstain=%t", confidence, rawAbstention)
			}
			if evaluation.Assessment.Confidence != confidence || evaluation.Assessment.Abstain != rawAbstention {
				t.Fatal("raw abstention evidence was overwritten")
			}
			checks++
		}
	}
	if checks != 10 {
		t.Fatalf("abstention domain checks = %d", checks)
	}
	t.Logf("exhaustively checked %d confidence/abstention boundary combinations", checks)
}

func TestExhaustiveSemanticLabelRiskRationaleProduct(t *testing.T) {
	checks := 0
	for _, label := range propertyLabels {
		for _, instruction := range propertyRisks {
			for _, goal := range propertyRisks {
				for _, phishing := range propertyRisks {
					for _, rationale := range propertyRationales {
						assessment := exhaustiveBaseAssessment()
						assessment.Label = label
						assessment.InstructionBoundaryRisk = instruction
						assessment.GoalDriftRisk = goal
						assessment.PhishingRisk = phishing
						assessment.RationaleCode = rationale
						if err := validateSemanticAssessment(&assessment); err != nil {
							t.Fatalf("valid enum product rejected: label=%q instruction=%q goal=%q phishing=%q rationale=%q: %v", label, instruction, goal, phishing, rationale, err)
						}
						for _, finding := range buildSemanticFindings(&assessment, 0) {
							if finding.Action != "observe" || finding.Source != "ai_guardrail" {
								t.Fatalf("non-observation finding in exhaustive domain: %+v", finding)
							}
						}
						checks++
					}
				}
			}
		}
	}
	if checks != 4608 {
		t.Fatalf("enum product checks = %d, expected 4608", checks)
	}
	t.Logf("exhaustively checked %d label/risk/rationale combinations", checks)
}

func TestExhaustiveSemanticSensitivityMovementLeakageDomain(t *testing.T) {
	categorySets := [][]string{{}}
	for _, category := range propertyCategories {
		categorySets = append(categorySets, []string{category})
	}
	checks := 0
	for _, categories := range categorySets {
		for _, sensitivity := range propertySensitivities {
			for _, movement := range propertyMovements {
				for _, leakage := range []bool{false, true} {
					assessment := exhaustiveBaseAssessment()
					assessment.SensitiveCategories = categories
					assessment.Sensitivity = sensitivity
					assessment.DataMovement = movement
					assessment.PossibleLeakage = leakage
					validSensitivity := (len(categories) == 0) == (sensitivity == "none")
					validLeakage := !leakage || len(categories) > 0 && (movement == "unknown" || movement == "unapproved_external")
					expected := validSensitivity && validLeakage
					actual := validateSemanticAssessment(&assessment) == nil
					if actual != expected {
						t.Fatalf("sensitivity/movement/leakage mismatch: categories=%v sensitivity=%q movement=%q leakage=%t expected=%t actual=%t", categories, sensitivity, movement, leakage, expected, actual)
					}
					checks++
				}
			}
		}
	}
	if checks != 440 {
		t.Fatalf("sensitivity domain checks = %d, expected 440", checks)
	}
	t.Logf("exhaustively checked %d sensitivity/movement/leakage combinations", checks)
}

func TestExhaustiveSemanticUnsupportedClassifications(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*SemanticAssessment)
	}{
		{"empty label", func(a *SemanticAssessment) { a.Label = "" }},
		{"unsupported label", func(a *SemanticAssessment) { a.Label = "unsupported" }},
		{"instruction risk", func(a *SemanticAssessment) { a.InstructionBoundaryRisk = "invalid" }},
		{"goal risk", func(a *SemanticAssessment) { a.GoalDriftRisk = "invalid" }},
		{"phishing risk", func(a *SemanticAssessment) { a.PhishingRisk = "invalid" }},
		{"rationale", func(a *SemanticAssessment) { a.RationaleCode = "invalid" }},
		{"sensitivity", func(a *SemanticAssessment) { a.Sensitivity = "invalid" }},
		{"movement", func(a *SemanticAssessment) { a.DataMovement = "invalid" }},
		{"category", func(a *SemanticAssessment) {
			a.SensitiveCategories = []string{"invalid"}
			a.Sensitivity = "confidential"
		}},
		{"negative confidence", func(a *SemanticAssessment) { a.Confidence = -0.000001 }},
		{"excess confidence", func(a *SemanticAssessment) { a.Confidence = 1.000001 }},
	}
	for _, category := range propertyCategories {
		category := category
		cases = append(cases, struct {
			name   string
			mutate func(*SemanticAssessment)
		}{"duplicate " + category, func(a *SemanticAssessment) {
			a.SensitiveCategories = []string{category, category}
			a.Sensitivity = "confidential"
		}})
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			assessment := exhaustiveBaseAssessment()
			testCase.mutate(&assessment)
			if err := validateSemanticAssessment(&assessment); err == nil {
				t.Fatal("unsupported classification was accepted")
			}
		})
	}
}
