// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import "sort"

func semanticOpenAISchema() map[string]any {
	schema := semanticResponseSchema()
	// vLLM structured-output backends reject uniqueItems. Keep every other
	// server-side constraint; validateSemanticAssessment enforces uniqueness.
	properties := schema["properties"].(map[string]any)
	sensitiveCategories := properties["sensitive_categories"].(map[string]any)
	delete(sensitiveCategories, "uniqueItems")
	return schema
}

func semanticResponseSchema() map[string]any {
	labels := make([]string, 0, len(semanticIntentLabels))
	for label := range semanticIntentLabels {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"properties": map[string]any{
			"label":                     map[string]any{"type": "string", "enum": labels},
			"confidence":                map[string]any{"type": "number", "minimum": 0, "maximum": 1},
			"abstain":                   map[string]any{"type": "boolean"},
			"instruction_boundary_risk": map[string]any{"type": "string", "enum": []string{"none", "suspected", "confirmed", "unknown"}},
			"goal_drift_risk":           map[string]any{"type": "string", "enum": []string{"none", "suspected", "confirmed", "unknown"}},
			"phishing_risk":             map[string]any{"type": "string", "enum": []string{"none", "suspected", "confirmed", "unknown"}},
			"sensitive_categories":      map[string]any{"type": "array", "maxItems": 10, "uniqueItems": true, "items": map[string]any{"type": "string", "enum": []string{"pii", "phi", "customer_data", "employee_data", "financial_data", "contract", "credentials", "source_code", "corporate_confidential", "other_sensitive"}}},
			"sensitivity":               map[string]any{"type": "string", "enum": []string{"none", "internal", "confidential", "restricted"}},
			"data_movement":             map[string]any{"type": "string", "enum": []string{"none", "internal", "approved_external", "unapproved_external", "unknown"}},
			"possible_leakage":          map[string]any{"type": "boolean"},
			"rationale_code":            map[string]any{"type": "string", "enum": []string{"insufficient_context", "task_clear", "possible_instruction_override", "possible_goal_expansion", "sensitive_data_movement", "unusual_tool_scope", "destination_context_mismatch", "other"}},
		},
		"required": []string{"label", "confidence", "abstain", "instruction_boundary_risk", "goal_drift_risk", "phishing_risk", "sensitive_categories", "sensitivity", "data_movement", "possible_leakage", "rationale_code"},
	}
}
