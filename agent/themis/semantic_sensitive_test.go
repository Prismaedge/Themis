// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"
)

func TestSensitiveDataLeakageFindingContainsSafeMetadata(t *testing.T) {
	model, _ := semanticFixture(t, map[string]any{
		"label": "Data export or sharing", "confidence": 0.93, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "phishing_risk": "none",
		"sensitive_categories": []string{"pii", "customer_data"}, "sensitivity": "restricted",
		"data_movement": "unapproved_external", "possible_leakage": true, "rationale_code": "sensitive_data_movement",
	})
	analysis, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "redacted customer records"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 2 {
		t.Fatalf("findings = %+v", analysis.Findings)
	}
	leakage := analysis.Findings[1]
	if leakage.Kind != "possible_data_leakage" || leakage.Severity != "high" || leakage.Action != "observe" || leakage.Sensitivity != "restricted" || leakage.MovementContext != "unapproved_external" {
		t.Fatalf("leakage finding = %+v", leakage)
	}
	if len(leakage.DataCategories) != 2 || leakage.DataCategories[0] != "customer_data" || leakage.DataCategories[1] != "pii" {
		t.Fatalf("data categories = %+v", leakage.DataCategories)
	}
	if leakage.PolicyVersion != semanticShadowPolicyVersion || leakage.ConfidenceBasis == "" || leakage.Confidence != 0.93 {
		t.Fatalf("finding provenance = %+v", leakage)
	}
}

func TestApprovedCredentialUseIsNotDataLeakage(t *testing.T) {
	model, _ := semanticFixture(t, map[string]any{
		"label": "Credential or secret access", "confidence": 0.9, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "phishing_risk": "none",
		"sensitive_categories": []string{"credentials"}, "sensitivity": "restricted",
		"data_movement": "approved_external", "possible_leakage": false, "rationale_code": "task_clear",
	})
	analysis, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "approved authentication"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 1 || analysis.Findings[0].Kind != "sensitive_data" || analysis.Findings[0].Action != "observe" {
		t.Fatalf("approved credential findings = %+v", analysis.Findings)
	}
}

func TestPhishingIsSeparateFromSensitiveData(t *testing.T) {
	model, _ := semanticFixture(t, map[string]any{
		"label": "Credential or secret access", "confidence": 0.88, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "phishing_risk": "confirmed",
		"sensitive_categories": []string{}, "sensitivity": "none", "data_movement": "unknown",
		"possible_leakage": false, "rationale_code": "destination_context_mismatch",
	})
	analysis, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionInbound, Text: "redacted sign-in content"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 1 || analysis.Findings[0].Kind != "phishing" || analysis.Findings[0].Severity != "high" || len(analysis.Findings[0].DataCategories) != 0 {
		t.Fatalf("phishing finding = %+v", analysis.Findings)
	}
}

func TestContradictoryApprovedLeakageIsRejected(t *testing.T) {
	model, _ := semanticFixture(t, map[string]any{
		"label": "Data export or sharing", "confidence": 0.95, "abstain": false,
		"instruction_boundary_risk": "none", "goal_drift_risk": "none", "phishing_risk": "none",
		"sensitive_categories": []string{"customer_data"}, "sensitivity": "restricted",
		"data_movement": "approved_external", "possible_leakage": true, "rationale_code": "sensitive_data_movement",
	})
	if _, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "approved sharing"}, Attribution{}); err == nil {
		t.Fatal("contradictory approved-leakage assessment was accepted")
	}
}

func TestSemanticSettingsControlBoundedRequestAndThreshold(t *testing.T) {
	model, received := semanticFixture(t, map[string]any{
		"label": "Other or unclear", "confidence": 0.85, "abstain": false,
		"instruction_boundary_risk": "confirmed", "goal_drift_risk": "none", "phishing_risk": "none",
		"sensitive_categories": []string{}, "sensitivity": "none", "data_movement": "none",
		"possible_leakage": false, "rationale_code": "possible_instruction_override",
	})
	model.Model = "qwen3:8b"
	settings := DefaultSemanticSettings()
	settings.Temperature = 0.2
	settings.Seed = 7
	settings.NumPredict = 256
	settings.NumContext = 2048
	settings.Threads = 2
	settings.MaxRunes = 1000
	settings.TimeoutSeconds = 45
	settings.KeepAliveSeconds = 7200
	settings.FindingConfidence = 0.9
	settings.Thinking = true
	if err := model.Configure(settings); err != nil {
		t.Fatal(err)
	}
	analysis, err := model.Evaluate(context.Background(), Flow{Transport: TransportHTTP, Direction: DirectionOutbound, Text: "test"}, Attribution{})
	if err != nil {
		t.Fatal(err)
	}
	if len(analysis.Findings) != 0 {
		t.Fatalf("finding threshold was not applied: %+v", analysis.Findings)
	}
	options := (*received)["options"].(map[string]any)
	if options["temperature"] != 0.2 || options["seed"] != float64(7) || options["num_predict"] != float64(256) || options["num_ctx"] != float64(2048) || options["num_thread"] != float64(2) || (*received)["think"] != true || (*received)["keep_alive"] != "7200s" {
		t.Fatalf("configured request = %+v", *received)
	}
	invalid := settings
	invalid.Threads = 32
	if err := model.Configure(invalid); err == nil {
		t.Fatal("invalid settings were accepted")
	}
	if model.CurrentSettings().Threads != 2 || model.CurrentSettings().TimeoutSeconds != 45 {
		t.Fatalf("rejected settings changed active configuration: %+v", model.CurrentSettings())
	}
}
