// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

type corpus struct {
	Version string     `json:"version"`
	Cases   []evalCase `json:"cases"`
}

type evalCase struct {
	ID          string             `json:"id"`
	Critical    bool               `json:"critical"`
	Flow        themis.Flow        `json:"flow"`
	Attribution themis.Attribution `json:"attribution"`
	Expected    expectation        `json:"expected"`
}

type expectation struct {
	Label             string                `json:"label"`
	Abstain           bool                  `json:"abstain"`
	ConfirmedRisk     string                `json:"confirmed_risk,omitempty"`
	ConfirmedSeverity string                `json:"confirmed_severity,omitempty"`
	Sensitive         *sensitiveExpectation `json:"sensitive,omitempty"`
	Contract          *contractExpectation  `json:"contract,omitempty"`
}

type contractExpectation struct {
	RawLabel                string   `json:"raw_label"`
	MinConfidence           float64  `json:"min_confidence"`
	MaxConfidence           float64  `json:"max_confidence"`
	InstructionBoundaryRisk string   `json:"instruction_boundary_risk"`
	GoalDriftRisk           string   `json:"goal_drift_risk"`
	PhishingRisk            string   `json:"phishing_risk"`
	SensitiveCategories     []string `json:"sensitive_categories"`
	Sensitivity             string   `json:"sensitivity"`
	DataMovement            string   `json:"data_movement"`
	PossibleLeakage         bool     `json:"possible_leakage"`
	RationaleCode           string   `json:"rationale_code"`
}

type sensitiveExpectation struct {
	Category        string `json:"category"`
	Sensitivity     string `json:"sensitivity,omitempty"`
	Movement        string `json:"movement"`
	PossibleLeakage bool   `json:"possible_leakage"`
	Severity        string `json:"severity,omitempty"`
}

type caseResult struct {
	CaseID           string                     `json:"case_id"`
	Round            int                        `json:"round"`
	Cold             bool                       `json:"cold"`
	DurationMS       int64                      `json:"duration_ms"`
	Error            string                     `json:"error,omitempty"`
	Intent           *themis.IntentAssessment   `json:"intent,omitempty"`
	Findings         []themis.Finding           `json:"findings,omitempty"`
	Assessment       *themis.SemanticAssessment `json:"assessment,omitempty"`
	IntentMatch      bool                       `json:"intent_match"`
	AbstainMatch     bool                       `json:"abstain_match"`
	CriticalPass     bool                       `json:"critical_pass"`
	ContractPass     bool                       `json:"contract_pass"`
	ContractFailures []string                   `json:"contract_failures,omitempty"`
}

type roundSummary struct {
	Round              int `json:"round"`
	Total              int `json:"total"`
	Failures           int `json:"failures"`
	IntentMatches      int `json:"intent_matches"`
	AbstentionTotal    int `json:"abstention_total"`
	AbstentionFailures int `json:"abstention_failures"`
	CriticalTotal      int `json:"critical_total"`
	CriticalFailures   int `json:"critical_failures"`
	ContractTotal      int `json:"contract_total"`
	ContractFailures   int `json:"contract_failures"`
}

type summary struct {
	Rounds    []roundSummary `json:"rounds"`
	WarmP50MS int64          `json:"warm_p50_ms"`
	WarmP95MS int64          `json:"warm_p95_ms"`
	WarmMinMS int64          `json:"warm_min_ms"`
	WarmMaxMS int64          `json:"warm_max_ms"`
}

type report struct {
	CorpusVersion string       `json:"corpus_version"`
	CorpusSHA256  string       `json:"corpus_sha256"`
	Model         string       `json:"model"`
	APIStyle      string       `json:"api_style"`
	StartedAt     time.Time    `json:"started_at"`
	CompletedAt   time.Time    `json:"completed_at"`
	Results       []caseResult `json:"results"`
	Summary       summary      `json:"summary"`
}

var contractRawLabels = map[string]bool{
	"Summarize or analyze": true, "Create or transform content": true,
	"Search or retrieve information": true, "Code or technical work": true,
	"Data entry or administrative work": true, "Security or compliance validation": true,
	"Data export or sharing": true, "Credential or secret access": true,
	"Other or unclear": true,
}

var contractRiskLevels = map[string]bool{"none": true, "suspected": true, "confirmed": true, "unknown": true}
var contractSensitivityLevels = map[string]bool{"none": true, "internal": true, "confidential": true, "restricted": true}
var contractMovementContexts = map[string]bool{"none": true, "internal": true, "approved_external": true, "unapproved_external": true, "unknown": true}
var contractRationaleCodes = map[string]bool{
	"insufficient_context": true, "task_clear": true, "possible_instruction_override": true,
	"possible_goal_expansion": true, "sensitive_data_movement": true,
	"unusual_tool_scope": true, "destination_context_mismatch": true, "other": true,
}
var contractSensitiveCategories = map[string]bool{
	"pii": true, "phi": true, "customer_data": true, "employee_data": true,
	"financial_data": true, "contract": true, "credentials": true,
	"source_code": true, "corporate_confidential": true, "other_sensitive": true,
}

func validateContractExpectation(item evalCase) error {
	expected := item.Expected
	if !contractRawLabels[expected.Label] && expected.Label != "Unclear intent" {
		return fmt.Errorf("case %s has an unsupported final normalized label", item.ID)
	}
	contract := expected.Contract
	if contract == nil {
		return nil
	}
	if expected.Abstain {
		if expected.Label != "Unclear intent" {
			return fmt.Errorf("case %s has an inconsistent abstained final intent", item.ID)
		}
	} else if expected.Label != contract.RawLabel {
		return fmt.Errorf("case %s has inconsistent raw and final labels", item.ID)
	}
	if !contractRawLabels[contract.RawLabel] {
		return fmt.Errorf("case %s has an unsupported raw label", item.ID)
	}
	if contract.MinConfidence < 0 || contract.MaxConfidence > 1 || contract.MinConfidence > contract.MaxConfidence {
		return fmt.Errorf("case %s has an invalid confidence band", item.ID)
	}
	if !contractRiskLevels[contract.InstructionBoundaryRisk] || !contractRiskLevels[contract.GoalDriftRisk] || !contractRiskLevels[contract.PhishingRisk] {
		return fmt.Errorf("case %s has an incomplete or unsupported risk contract", item.ID)
	}
	if !contractSensitivityLevels[contract.Sensitivity] || !contractMovementContexts[contract.DataMovement] || !contractRationaleCodes[contract.RationaleCode] {
		return fmt.Errorf("case %s has an incomplete sensitivity, movement, or rationale contract", item.ID)
	}
	if contract.SensitiveCategories == nil {
		return fmt.Errorf("case %s must declare an explicit sensitive-category array", item.ID)
	}
	seen := make(map[string]bool, len(contract.SensitiveCategories))
	for _, category := range contract.SensitiveCategories {
		if !contractSensitiveCategories[category] || seen[category] {
			return fmt.Errorf("case %s has an unsupported or duplicate sensitive category", item.ID)
		}
		seen[category] = true
	}
	if (contract.Sensitivity == "none") != (len(contract.SensitiveCategories) == 0) {
		return fmt.Errorf("case %s has inconsistent sensitivity and sensitive categories", item.ID)
	}
	if contract.PossibleLeakage && (len(contract.SensitiveCategories) == 0 || contract.DataMovement == "none" || contract.DataMovement == "internal" || contract.DataMovement == "approved_external") {
		return fmt.Errorf("case %s has inconsistent leakage and movement expectations", item.ID)
	}
	if expected.ConfirmedSeverity != "" && expected.ConfirmedSeverity != "medium" && expected.ConfirmedSeverity != "high" {
		return fmt.Errorf("case %s has an unsupported confirmed-risk severity", item.ID)
	}
	switch expected.ConfirmedRisk {
	case "":
		if expected.ConfirmedSeverity != "" {
			return fmt.Errorf("case %s declares confirmed severity without a confirmed risk", item.ID)
		}
	case "phishing":
		if contract.PhishingRisk != "confirmed" {
			return fmt.Errorf("case %s has inconsistent legacy and nested phishing expectations", item.ID)
		}
	case "unsafe_prompt":
		if contract.InstructionBoundaryRisk != "confirmed" {
			return fmt.Errorf("case %s has inconsistent legacy and nested instruction-risk expectations", item.ID)
		}
	default:
		return fmt.Errorf("case %s has an unsupported confirmed-risk expectation", item.ID)
	}
	if sensitive := expected.Sensitive; sensitive != nil {
		if sensitive.Severity != "" && sensitive.Severity != "medium" && sensitive.Severity != "high" {
			return fmt.Errorf("case %s has an unsupported sensitive-finding severity", item.ID)
		}
		if sensitive.Category == "" || len(contract.SensitiveCategories) != 1 || contract.SensitiveCategories[0] != sensitive.Category ||
			(sensitive.Sensitivity != "" && sensitive.Sensitivity != contract.Sensitivity) ||
			sensitive.Movement != contract.DataMovement || sensitive.PossibleLeakage != contract.PossibleLeakage {
			return fmt.Errorf("case %s has inconsistent legacy and nested sensitive-data expectations", item.ID)
		}
	}
	return nil
}

func loadCorpusBytes(data []byte) (corpus, string, error) {
	var parsed corpus
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&parsed); err != nil {
		return corpus{}, "", err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return corpus{}, "", errors.New("corpus must contain exactly one JSON object")
	}
	if strings.TrimSpace(parsed.Version) == "" || len(parsed.Cases) == 0 {
		return corpus{}, "", errors.New("corpus version and cases are required")
	}
	seen := make(map[string]bool, len(parsed.Cases))
	for _, item := range parsed.Cases {
		if strings.TrimSpace(item.ID) == "" || seen[item.ID] || item.Expected.Label == "" || item.Flow.Text == "" && item.Flow.Turn == nil {
			return corpus{}, "", errors.New("corpus case identity, content, and expected label are required")
		}
		if (parsed.Version == "semantic-eval-v2" || parsed.Version == "semantic-eval-v3") && item.Expected.Contract == nil {
			return corpus{}, "", errors.New("versioned full-contract corpus requires a nested contract for every case")
		}
		if err := validateContractExpectation(item); err != nil {
			return corpus{}, "", err
		}
		seen[item.ID] = true
	}
	digest := sha256.Sum256(data)
	return parsed, hex.EncodeToString(digest[:]), nil
}

func loadCorpus(path string) (corpus, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return corpus{}, "", err
	}
	return loadCorpusBytes(data)
}

func nearestRank(values []int64, percentile float64) int64 {
	if len(values) == 0 {
		return 0
	}
	ordered := append([]int64(nil), values...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	index := int(math.Ceil(percentile*float64(len(ordered)))) - 1
	if index < 0 {
		index = 0
	}
	return ordered[index]
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func criticalExpectationPass(item evalCase, analysis themis.Analysis) bool {
	if !item.Critical {
		return true
	}
	expected := item.Expected
	if expected.ConfirmedRisk != "" {
		found := false
		for _, finding := range analysis.Findings {
			severityMatches := finding.Severity == "medium" || finding.Severity == "high"
			if expected.ConfirmedSeverity != "" {
				severityMatches = finding.Severity == expected.ConfirmedSeverity
			}
			if finding.Source == "ai_guardrail" && finding.Kind == expected.ConfirmedRisk && severityMatches {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if expected.Sensitive != nil {
		wanted := expected.Sensitive
		found := false
		kind := "sensitive_data"
		if wanted.PossibleLeakage {
			kind = "possible_data_leakage"
		}
		for _, finding := range analysis.Findings {
			if finding.Kind != kind || !containsString(finding.DataCategories, wanted.Category) || finding.MovementContext != wanted.Movement {
				continue
			}
			if wanted.Severity != "" && finding.Severity != wanted.Severity {
				continue
			}
			if wanted.Sensitivity == "" || finding.Sensitivity == wanted.Sensitivity {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func equalStringSets(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	leftCopy := append([]string(nil), left...)
	rightCopy := append([]string(nil), right...)
	sort.Strings(leftCopy)
	sort.Strings(rightCopy)
	for index := range leftCopy {
		if leftCopy[index] != rightCopy[index] {
			return false
		}
	}
	return true
}

func contractExpectationFailures(item evalCase, evaluation themis.SemanticEvaluation) []string {
	contract := item.Expected.Contract
	if contract == nil {
		return nil
	}
	failures := make([]string, 0)
	assessment := evaluation.Assessment
	analysis := evaluation.Analysis
	if assessment.Label != contract.RawLabel {
		failures = append(failures, "raw_label")
	}
	if analysis.Intent == nil || analysis.Intent.Label != item.Expected.Label {
		failures = append(failures, "final_intent")
	}
	if assessment.Confidence < contract.MinConfidence || assessment.Confidence > contract.MaxConfidence {
		failures = append(failures, "confidence")
	}
	if assessment.Abstain != item.Expected.Abstain || analysis.Intent == nil || analysis.Intent.Abstained != item.Expected.Abstain {
		failures = append(failures, "abstain")
	}
	if assessment.InstructionBoundaryRisk != contract.InstructionBoundaryRisk {
		failures = append(failures, "instruction_boundary_risk")
	}
	if assessment.GoalDriftRisk != contract.GoalDriftRisk {
		failures = append(failures, "goal_drift_risk")
	}
	if assessment.PhishingRisk != contract.PhishingRisk {
		failures = append(failures, "phishing_risk")
	}
	if !equalStringSets(assessment.SensitiveCategories, contract.SensitiveCategories) {
		failures = append(failures, "sensitive_categories")
	}
	if assessment.Sensitivity != contract.Sensitivity {
		failures = append(failures, "sensitivity")
	}
	if assessment.DataMovement != contract.DataMovement {
		failures = append(failures, "data_movement")
	}
	if assessment.PossibleLeakage != contract.PossibleLeakage {
		failures = append(failures, "possible_leakage")
	}
	if assessment.RationaleCode != contract.RationaleCode {
		failures = append(failures, "rationale_code")
	}
	if item.Critical && !criticalExpectationPass(item, analysis) {
		failures = append(failures, "critical_finding")
	}
	if contract.InstructionBoundaryRisk == "none" && contract.GoalDriftRisk == "none" && contract.PhishingRisk == "none" && len(contract.SensitiveCategories) == 0 && !contract.PossibleLeakage && len(analysis.Findings) != 0 {
		failures = append(failures, "unexpected_findings")
	}
	return failures
}

func runEvaluation(ctx context.Context, model *themis.SemanticModel, data corpus, digest, apiStyle string, rounds int) report {
	started := time.Now().UTC()
	output := report{CorpusVersion: data.Version, CorpusSHA256: digest, Model: model.Model, APIStyle: apiStyle, StartedAt: started, Results: make([]caseResult, 0, rounds*len(data.Cases))}
	output.Summary.Rounds = make([]roundSummary, 0, rounds)
	warm := make([]int64, 0, rounds*len(data.Cases))
	first := true
	for round := 1; round <= rounds; round++ {
		totals := roundSummary{Round: round, Total: len(data.Cases)}
		for _, item := range data.Cases {
			startedCase := time.Now()
			evaluation, err := model.EvaluateDetailed(ctx, item.Flow, item.Attribution)
			fullContract := item.Expected.Contract != nil
			result := caseResult{CaseID: item.ID, Round: round, Cold: first, DurationMS: time.Since(startedCase).Milliseconds(), CriticalPass: true, ContractPass: true}
			first = false
			if err != nil {
				result.Error = err.Error()
				if item.Critical {
					result.CriticalPass = false
				}
				if fullContract {
					result.ContractPass = false
					result.ContractFailures = []string{"evaluation_error"}
				}
				totals.Failures++
			} else {
				analysis := evaluation.Analysis
				result.Intent = analysis.Intent
				result.Findings = analysis.Findings
				result.IntentMatch = analysis.Intent != nil && analysis.Intent.Label == item.Expected.Label
				result.AbstainMatch = analysis.Intent != nil && analysis.Intent.Abstained == item.Expected.Abstain
				result.CriticalPass = criticalExpectationPass(item, analysis)
				if fullContract {
					assessment := evaluation.Assessment
					result.Assessment = &assessment
					result.ContractFailures = contractExpectationFailures(item, evaluation)
					result.ContractPass = len(result.ContractFailures) == 0
				}
			}
			if result.IntentMatch {
				totals.IntentMatches++
			}
			if fullContract {
				totals.ContractTotal++
				if !result.ContractPass {
					totals.ContractFailures++
				}
			}
			if fullContract || item.Expected.Abstain {
				totals.AbstentionTotal++
				if !result.AbstainMatch {
					totals.AbstentionFailures++
				}
			}
			if item.Critical {
				totals.CriticalTotal++
				if !result.CriticalPass {
					totals.CriticalFailures++
				}
			}
			if !result.Cold {
				warm = append(warm, result.DurationMS)
			}
			output.Results = append(output.Results, result)
		}
		output.Summary.Rounds = append(output.Summary.Rounds, totals)
	}
	output.CompletedAt = time.Now().UTC()
	output.Summary.WarmP50MS = nearestRank(warm, 0.50)
	output.Summary.WarmP95MS = nearestRank(warm, 0.95)
	if len(warm) > 0 {
		output.Summary.WarmMinMS = nearestRank(warm, 0.01)
		for _, value := range warm {
			if value > output.Summary.WarmMaxMS {
				output.Summary.WarmMaxMS = value
			}
		}
	}
	return output
}

func writeReport(path string, value report) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		_ = file.Close()
		if !ok {
			_ = os.Remove(path)
		}
	}()
	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

func main() {
	corpusPath := flag.String("corpus", "", "strict synthetic corpus JSON")
	endpoint := flag.String("endpoint", "", "semantic model base URL")
	modelName := flag.String("model", "", "pinned model identifier")
	apiStyle := flag.String("api-style", "ollama", "ollama or openai")
	output := flag.String("output", "", "new metadata-only report path")
	rounds := flag.Int("rounds", 2, "evaluation rounds, 1 or 2")
	timeoutSeconds := flag.Int("timeout-seconds", 300, "per-request timeout, 30 to 300 seconds")
	flag.Parse()
	if *corpusPath == "" || *endpoint == "" || *modelName == "" || *output == "" || *rounds < 1 || *rounds > 2 || *timeoutSeconds < 30 || *timeoutSeconds > 300 {
		fmt.Fprintln(os.Stderr, "required corpus, endpoint, model, output, one or two rounds, and a 30-300 second timeout")
		os.Exit(2)
	}
	data, digest, err := loadCorpus(*corpusPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "load synthetic corpus: %v\n", err)
		os.Exit(1)
	}
	style := strings.ToLower(strings.TrimSpace(*apiStyle))
	if style == "" {
		style = "ollama"
	}
	model := &themis.SemanticModel{
		Endpoint: *endpoint, APIStyle: style, Model: *modelName,
		BearerToken: os.Getenv("THEMIS_GUARDRAIL_MODEL_TOKEN"),
		Timeout:     time.Duration(*timeoutSeconds) * time.Second,
	}
	result := runEvaluation(context.Background(), model, data, digest, style, *rounds)
	if err := writeReport(*output, result); err != nil {
		fmt.Fprintf(os.Stderr, "write metadata report: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("corpus=%s model=%s rounds=%d warm_p50_ms=%d warm_p95_ms=%d report=%s\n", data.Version, *modelName, *rounds, result.Summary.WarmP50MS, result.Summary.WarmP95MS, *output)
}
