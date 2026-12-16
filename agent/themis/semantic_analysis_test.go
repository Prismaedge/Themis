package themis

import (
	"strings"
	"testing"
)

func TestRedactSemanticTextUsesPipelockRegistry(t *testing.T) {
	input := "Card 4111 1111 1111 1111 and SSN 123-45-6789"
	output, categories, err := RedactSemanticText(input)
	if err != nil {
		t.Fatal(err)
	}
	if output == input || strings.Contains(output, "4111") || strings.Contains(output, "123-45-6789") {
		t.Fatalf("sensitive text was not redacted: %q", output)
	}
	joined := strings.Join(categories, ",")
	if !strings.Contains(joined, "credit-card") || !strings.Contains(joined, "ssn") {
		t.Fatalf("redaction categories=%v", categories)
	}
	benign, categories, err := RedactSemanticText("Summarize this ordinary security fixture.")
	if err != nil {
		t.Fatal(err)
	}
	if benign != "Summarize this ordinary security fixture." || len(categories) != 0 {
		t.Fatalf("benign redaction=%q categories=%v", benign, categories)
	}
}

func TestSemanticAnalysisPolicyScopesEndpointActivation(t *testing.T) {
	engine := testEngine(t, Options{Mode: "audit", EndpointID: "WIN-CANARY"})
	policy := SemanticAnalysisPolicy{
		Enabled: true, EndpointIDs: []string{"WIN-CANARY"}, ContentMode: "redacted", MaxTextBytes: 1024,
		RetentionSeconds: 60, Engines: []string{"presidio", "ai_guardrail"},
	}
	if err := engine.SetSemanticAnalysisPolicy(policy); err != nil {
		t.Fatal(err)
	}
	if !engine.SemanticAnalysisEnabled("WIN-CANARY") {
		t.Fatal("canary endpoint was not enabled")
	}
	if engine.SemanticAnalysisEnabled("WIN-OTHER") {
		t.Fatal("unlisted endpoint was enabled")
	}
	engine.SetPolicySyncStatus("failed")
	if engine.SemanticAnalysisEnabled("WIN-CANARY") {
		t.Fatal("semantic analysis remained enabled after policy synchronization failure")
	}
	engine.SetPolicySyncStatus("current")
	invalid := policy
	invalid.ContentMode = "raw"
	if err := engine.SetSemanticAnalysisPolicy(invalid); err == nil {
		t.Fatal("raw policy was accepted")
	}
}
