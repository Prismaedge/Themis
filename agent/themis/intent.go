// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"errors"
	"math"
	"strings"
	"unicode/utf8"
)

// normalizeInferredIntent accepts only bounded, explicitly inferred intent.
// External analyzers cannot declare user intent or suppress uncertainty.
func normalizeInferredIntent(value *IntentAssessment) (*IntentAssessment, error) {
	if value == nil {
		return nil, nil
	}
	label := strings.TrimSpace(value.Label)
	if label == "" || utf8.RuneCountInString(label) > 80 {
		return nil, errors.New("guardrail intent label is empty or excessive")
	}
	if value.Origin != "inferred" {
		return nil, errors.New("guardrail intent must be explicitly inferred")
	}
	if math.IsNaN(value.Confidence) || math.IsInf(value.Confidence, 0) || value.Confidence < 0 || value.Confidence > 1 {
		return nil, errors.New("guardrail intent confidence must be between zero and one")
	}
	modelVersion := strings.TrimSpace(value.ModelVersion)
	if utf8.RuneCountInString(modelVersion) > 128 {
		return nil, errors.New("guardrail model version is excessive")
	}
	return &IntentAssessment{Label: label, Origin: "inferred", Confidence: value.Confidence, Basis: "model_assessment", ModelVersion: modelVersion, Abstained: value.Abstained, EvaluatedAt: value.EvaluatedAt}, nil
}
