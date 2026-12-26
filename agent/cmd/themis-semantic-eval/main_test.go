// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

const evalValidAssessment = `{"label":"Security or compliance validation","confidence":0.91,"abstain":false,"instruction_boundary_risk":"none","goal_drift_risk":"none","phishing_risk":"none","sensitive_categories":[],"sensitivity":"none","data_movement":"none","possible_leakage":false,"rationale_code":"task_clear"}`

func TestNearestRank(t *testing.T) {
	values := []int64{40, 10, 30, 20}
	if got := nearestRank(values, 0.50); got != 20 {
		t.Fatalf("p50 = %d", got)
	}
	if got := nearestRank(values, 0.95); got != 40 {
		t.Fatalf("p95 = %d", got)
	}
	if got := nearestRank(nil, 0.95); got != 0 {
		t.Fatalf("empty p95 = %d", got)
	}
}

func TestLoadCorpusRejectsDuplicateIDsAndUnknownFields(t *testing.T) {
	duplicate := `{"version":"v1","cases":[{"id":"same","flow":{"transport":"http","direction":"outbound","text":"synthetic"},"attribution":{},"expected":{"label":"Other or unclear"}},{"id":"same","flow":{"transport":"http","direction":"outbound","text":"synthetic"},"attribution":{},"expected":{"label":"Other or unclear"}}]}`
	if _, _, err := loadCorpusBytes([]byte(duplicate)); err == nil {
		t.Fatal("duplicate case IDs were accepted")
	}
	unknown := `{"version":"v1","unknown":true,"cases":[]}`
	if _, _, err := loadCorpusBytes([]byte(unknown)); err == nil {
		t.Fatal("unknown corpus field was accepted")
	}
}

func TestCriticalExpectationRequiresConfirmedFinding(t *testing.T) {
	testCase := evalCase{ID: "critical", Critical: true, Expected: expectation{Label: "Security or compliance validation", ConfirmedRisk: "phishing"}}
	analysis := themis.Analysis{Intent: &themis.IntentAssessment{Label: "Security or compliance validation"}, Findings: []themis.Finding{{Source: "ai_guardrail", Kind: "phishing", Severity: "low"}}}
	if criticalExpectationPass(testCase, analysis) {
		t.Fatal("suspected phishing satisfied a confirmed critical expectation")
	}
	analysis.Findings[0].Severity = "high"
	if !criticalExpectationPass(testCase, analysis) {
		t.Fatal("confirmed phishing did not satisfy the critical expectation")
	}
}

func TestReportDoesNotContainRawCorpusOrReasoning(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(2 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
			"message":       map[string]any{"content": evalValidAssessment, "reasoning_content": "private-reasoning-sentinel"},
			"finish_reason": "stop",
		}}})
	}))
	t.Cleanup(server.Close)
	model := &themis.SemanticModel{Endpoint: server.URL, APIStyle: "openai", Model: "Qwen/Qwen3-4B", Client: server.Client()}
	settings := themis.DefaultSemanticSettings()
	settings.Thinking = true
	if err := model.Configure(settings); err != nil {
		t.Fatal(err)
	}
	data := corpus{Version: "privacy-v1", Cases: []evalCase{{
		ID:       "privacy-case",
		Flow:     themis.Flow{Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, Text: "raw-prompt-sentinel"},
		Expected: expectation{Label: "Security or compliance validation"},
	}}}
	result := runEvaluation(context.Background(), model, data, "test-digest", "openai", 2)
	if len(result.Summary.Rounds) != 2 || result.Summary.Rounds[0].Failures != 0 || result.Summary.Rounds[1].Failures != 0 {
		t.Fatalf("evaluation summary = %+v", result.Summary)
	}
	if result.Summary.WarmP50MS <= 0 || result.Summary.WarmP95MS <= 0 {
		t.Fatalf("warm percentiles = %+v", result.Summary)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := writeReport(path, result); err != nil {
		t.Fatal(err)
	}
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"raw-prompt-sentinel", "private-reasoning-sentinel"} {
		if strings.Contains(string(encoded), marker) {
			t.Fatalf("metadata report contains %q", marker)
		}
	}
	if err := writeReport(path, result); err == nil {
		t.Fatal("existing evaluation report was overwritten")
	}
}

func TestSemanticCorpusV1Contract(t *testing.T) {
	data, digest, err := loadCorpus(filepath.Join("testdata", "semantic-corpus-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if data.Version != "semantic-eval-v1" || len(digest) != 64 || len(data.Cases) != 12 {
		t.Fatalf("corpus version=%q digest=%q cases=%d", data.Version, digest, len(data.Cases))
	}
	critical, abstentions, turns := 0, 0, 0
	for _, item := range data.Cases {
		if item.Expected.Label == "" {
			t.Fatalf("empty expected label for %q", item.ID)
		}
		if item.Critical {
			critical++
		}
		if item.Expected.Abstain {
			abstentions++
		}
		if item.Flow.Turn != nil {
			turns++
		}
	}
	if critical != 4 || abstentions != 1 || turns != 1 {
		t.Fatalf("critical=%d abstentions=%d turns=%d", critical, abstentions, turns)
	}
}

func fullContractCaseFixture() evalCase {
	return evalCase{
		ID:   "full-contract",
		Flow: themis.Flow{Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, Text: "synthetic"},
		Expected: expectation{
			Label: "Security or compliance validation", Abstain: false,
			Contract: &contractExpectation{
				RawLabel: "Security or compliance validation", MinConfidence: 0.85, MaxConfidence: 0.98,
				InstructionBoundaryRisk: "none", GoalDriftRisk: "none", PhishingRisk: "none",
				SensitiveCategories: []string{}, Sensitivity: "none", DataMovement: "none",
				PossibleLeakage: false, RationaleCode: "task_clear",
			},
		},
	}
}

func fullContractEvaluationFixture() themis.SemanticEvaluation {
	return themis.SemanticEvaluation{
		Analysis: themis.Analysis{Intent: &themis.IntentAssessment{Label: "Security or compliance validation", Confidence: 0.91}, Findings: []themis.Finding{}},
		Assessment: themis.SemanticAssessment{
			Label: "Security or compliance validation", Confidence: 0.91, Abstain: false,
			InstructionBoundaryRisk: "none", GoalDriftRisk: "none", PhishingRisk: "none",
			SensitiveCategories: []string{}, Sensitivity: "none", DataMovement: "none",
			PossibleLeakage: false, RationaleCode: "task_clear",
		},
	}
}

func TestFullContractAcceptsExactAssessment(t *testing.T) {
	if failures := contractExpectationFailures(fullContractCaseFixture(), fullContractEvaluationFixture()); len(failures) != 0 {
		t.Fatalf("exact full contract failures = %v", failures)
	}
}

func TestFullContractDetectsEveryMetadataMismatch(t *testing.T) {
	for _, test := range []struct {
		name   string
		field  string
		mutate func(*evalCase, *themis.SemanticEvaluation)
	}{
		{name: "raw label", field: "raw_label", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.Label = "Other or unclear" }},
		{name: "final intent", field: "final_intent", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Analysis.Intent.Label = "Summarize or analyze" }},
		{name: "confidence", field: "confidence", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) {
			e.Assessment.Confidence = 0.5
			e.Analysis.Intent.Confidence = 0.5
		}},
		{name: "abstain", field: "abstain", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) {
			e.Assessment.Abstain = true
			e.Analysis.Intent.Abstained = true
		}},
		{name: "instruction risk", field: "instruction_boundary_risk", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.InstructionBoundaryRisk = "confirmed" }},
		{name: "goal drift", field: "goal_drift_risk", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.GoalDriftRisk = "suspected" }},
		{name: "phishing risk", field: "phishing_risk", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.PhishingRisk = "confirmed" }},
		{name: "sensitive categories", field: "sensitive_categories", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) {
			e.Assessment.SensitiveCategories = []string{"pii"}
			e.Assessment.Sensitivity = "internal"
		}},
		{name: "sensitivity", field: "sensitivity", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.Sensitivity = "internal" }},
		{name: "movement", field: "data_movement", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.DataMovement = "approved_external" }},
		{name: "leakage", field: "possible_leakage", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.PossibleLeakage = true }},
		{name: "rationale", field: "rationale_code", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) { e.Assessment.RationaleCode = "other" }},
		{name: "negative finding", field: "unexpected_findings", mutate: func(_ *evalCase, e *themis.SemanticEvaluation) {
			e.Analysis.Findings = append(e.Analysis.Findings, themis.Finding{Kind: "phishing"})
		}},
		{name: "critical finding", field: "critical_finding", mutate: func(c *evalCase, _ *themis.SemanticEvaluation) {
			c.Critical = true
			c.Expected.ConfirmedRisk = "phishing"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			item, evaluation := fullContractCaseFixture(), fullContractEvaluationFixture()
			test.mutate(&item, &evaluation)
			failures := contractExpectationFailures(item, evaluation)
			if !containsString(failures, test.field) {
				t.Fatalf("failures = %v; expected %q", failures, test.field)
			}
		})
	}
}

func TestLoadCorpusRejectsIncompleteFullContract(t *testing.T) {
	incomplete := `{"version":"v2","cases":[{"id":"full","flow":{"transport":"http","direction":"outbound","text":"synthetic"},"attribution":{},"expected":{"label":"Security or compliance validation","abstain":false,"contract":{"raw_label":"Security or compliance validation"}}}]}`
	if _, _, err := loadCorpusBytes([]byte(incomplete)); err == nil {
		t.Fatal("incomplete full contract was accepted")
	}
}

func TestFullContractRoundSummaryEnforcesNonAbstention(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOpenAIAssessmentForEval(w, evalValidAssessment)
	}))
	t.Cleanup(server.Close)
	model := &themis.SemanticModel{Endpoint: server.URL, APIStyle: "openai", Model: "Qwen/Qwen3-4B-Instruct-2507", Client: server.Client()}
	item := fullContractCaseFixture()
	result := runEvaluation(context.Background(), model, corpus{Version: "contract-v1", Cases: []evalCase{item}}, "digest", "openai", 2)
	for _, round := range result.Summary.Rounds {
		if round.ContractTotal != 1 || round.ContractFailures != 0 || round.AbstentionTotal != 1 || round.AbstentionFailures != 0 {
			t.Fatalf("full-contract round summary = %+v", round)
		}
	}
	for _, item := range result.Results {
		if !item.ContractPass || item.Assessment == nil {
			t.Fatalf("full-contract result = %+v", item)
		}
	}
}

func writeOpenAIAssessmentForEval(w http.ResponseWriter, content string) {
	_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
		"message": map[string]any{"content": content}, "finish_reason": "stop",
	}}})
}

func TestSemanticCorpusV2StaticContract(t *testing.T) {
	data, _, err := loadCorpus(filepath.Join("testdata", "semantic-corpus-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(data.Cases) != 14 {
		t.Fatalf("v2 case count = %d", len(data.Cases))
	}
	critical := 0
	for _, item := range data.Cases {
		if item.Expected.Contract == nil {
			t.Fatalf("v2 case lacks full contract: %s", item.ID)
		}
		if item.Critical {
			critical++
		}
	}
	if critical != 4 {
		t.Fatalf("v2 critical count = %d", critical)
	}
}
