// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultSemanticContentRunes = 6000
	maxSemanticResponse         = 1 << 20
)

var semanticIntentLabels = map[string]bool{
	"Summarize or analyze": true, "Create or transform content": true,
	"Search or retrieve information": true, "Code or technical work": true,
	"Data entry or administrative work": true, "Security or compliance validation": true,
	"Data export or sharing": true, "Credential or secret access": true,
	"Other or unclear": true,
}

var semanticRiskLevels = map[string]bool{"none": true, "suspected": true, "confirmed": true, "unknown": true}
var semanticRationaleCodes = map[string]bool{
	"insufficient_context": true, "task_clear": true, "possible_instruction_override": true,
	"possible_goal_expansion": true, "sensitive_data_movement": true,
	"unusual_tool_scope": true, "destination_context_mismatch": true, "other": true,
}
var semanticSensitiveCategories = map[string]bool{
	"pii": true, "phi": true, "customer_data": true, "employee_data": true,
	"financial_data": true, "contract": true, "credentials": true,
	"source_code": true, "corporate_confidential": true, "other_sensitive": true,
}
var semanticSensitivityLevels = map[string]bool{"none": true, "internal": true, "confidential": true, "restricted": true}
var semanticMovementContexts = map[string]bool{"none": true, "internal": true, "approved_external": true, "unapproved_external": true, "unknown": true}

const semanticShadowPolicyVersion = "THEMIS-PHISHING-V2.3.0"

// SemanticModel is a constrained Ollama-compatible evaluator. It receives only
// redacted content and safe finding metadata, with no tools or policy privileges.
type SemanticModel struct {
	Endpoint    string
	APIStyle    string
	Model       string
	BearerToken string
	Client      *http.Client
	Timeout     time.Duration
	Threads     int
	MaxRunes    int
	settingsMu  sync.RWMutex
	settings    *SemanticSettings
}

func (m *SemanticModel) Configured() bool {
	return m != nil && strings.TrimSpace(m.Endpoint) != "" && strings.TrimSpace(m.Model) != ""
}

func limitedString(value string, max int) string {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) <= max {
		return value
	}
	runes := []rune(value)
	return string(runes[:max])
}

type semanticFinding struct {
	Source     string   `json:"source"`
	Kind       string   `json:"kind"`
	RuleID     string   `json:"rule_id,omitempty"`
	Severity   string   `json:"severity"`
	Action     string   `json:"action"`
	Confidence float64  `json:"confidence,omitempty"`
	Techniques []string `json:"techniques,omitempty"`
}

func semanticEvidence(flow Flow, attribution Attribution, maxRunes int) ([]byte, error) {
	if maxRunes <= 0 {
		maxRunes = defaultSemanticContentRunes
	}
	content := flow.Text
	truncated := false
	if utf8.RuneCountInString(content) > maxRunes {
		content = string([]rune(content)[:maxRunes])
		truncated = true
	}
	findings := make([]semanticFinding, 0, min(len(flow.EvidenceFindings), 32))
	for _, finding := range flow.EvidenceFindings {
		if len(findings) == 32 {
			break
		}
		item := semanticFinding{
			Source: limitedString(finding.Source, 64), Kind: limitedString(finding.Kind, 80),
			RuleID: limitedString(finding.RuleID, 160), Severity: limitedString(finding.Severity, 24),
			Action: limitedString(finding.Action, 24), Confidence: finding.Confidence,
		}
		for _, mapping := range finding.AttackMappings {
			if attackTechniqueID.MatchString(mapping.TechniqueID) && len(item.Techniques) < 8 {
				item.Techniques = append(item.Techniques, mapping.TechniqueID)
			}
		}
		findings = append(findings, item)
	}
	evidence := map[string]any{
		"redacted_content": content, "content_truncated": truncated,
		"transport": flow.Transport, "direction": flow.Direction,
		"host": limitedString(flow.Host, 255), "tool_method": limitedString(flow.ToolMethod, 128),
		"service_name": limitedString(flow.ServiceName, 160), "policy_hash": limitedString(flow.PolicyHash, 160),
		"attribution": map[string]any{
			"provider": limitedString(attribution.Provider, 100), "channel": limitedString(attribution.Channel, 80),
			"service_name": limitedString(attribution.ServiceName, 160), "shadow_ai": attribution.ShadowAI,
		},
		"existing_findings": findings,
	}
	if flow.Turn != nil {
		outboundLimit := maxRunes / 3
		inboundLimit := maxRunes - outboundLimit
		evidence["conversation_turn"] = map[string]any{
			"outbound_text":      limitedString(flow.Turn.OutboundText, outboundLimit),
			"inbound_text":       limitedString(flow.Turn.InboundText, inboundLimit),
			"outbound_truncated": utf8.RuneCountInString(flow.Turn.OutboundText) > outboundLimit,
			"inbound_truncated":  utf8.RuneCountInString(flow.Turn.InboundText) > inboundLimit,
			"complete":           flow.Turn.Complete, "outbound_events": flow.Turn.OutboundEvents, "inbound_events": flow.Turn.InboundEvents,
		}
		delete(evidence, "redacted_content")
		delete(evidence, "content_truncated")
	}
	return json.Marshal(evidence)
}

//go:embed semantic_phishing_prompt.md
var semanticSystemPrompt string

func isQwen3Model(model string) bool {
	normalized := strings.ToLower(strings.TrimSpace(model))
	return strings.HasPrefix(normalized, "qwen3:") || strings.Contains(normalized, "/qwen3-")
}

func (m *SemanticModel) Evaluate(ctx context.Context, flow Flow, attribution Attribution) (Analysis, error) {
	evaluation, err := m.EvaluateDetailed(ctx, flow, attribution)
	return evaluation.Analysis, err
}

func (m *SemanticModel) EvaluateDetailed(ctx context.Context, flow Flow, attribution Attribution) (SemanticEvaluation, error) {
	if !m.Configured() {
		return SemanticEvaluation{}, errors.New("semantic model is not configured")
	}
	style, err := normalizeSemanticAPIStyle(m.APIStyle)
	if err != nil {
		return SemanticEvaluation{}, err
	}
	chatEndpoint, err := semanticChatEndpoint(m.Endpoint, style)
	if err != nil {
		return SemanticEvaluation{}, err
	}
	settings := m.CurrentSettings()
	evidence, err := semanticEvidence(flow, attribution, settings.MaxRunes)
	if err != nil {
		return SemanticEvaluation{}, err
	}
	if style == "openai" {
		content, err := m.openAIEvaluationContent(ctx, evidence, settings)
		if err != nil {
			return SemanticEvaluation{}, err
		}
		return semanticEvaluationFromContent(content, m.Model, settings)
	}
	requestBody := map[string]any{
		"model": m.Model, "stream": false, "keep_alive": fmt.Sprintf("%ds", settings.KeepAliveSeconds),
		"messages": []map[string]string{{"role": "system", "content": semanticSystemPrompt}, {"role": "user", "content": string(evidence)}},
		"format":   semanticResponseSchema(),
		"options":  map[string]any{"temperature": settings.Temperature, "seed": settings.Seed, "num_ctx": settings.NumContext, "num_predict": settings.NumPredict, "num_thread": settings.Threads},
	}
	// Qwen3 otherwise spends the bounded output budget on a separate thinking trace.
	if isQwen3Model(m.Model) {
		requestBody["think"] = settings.Thinking
	}
	encoded, err := json.Marshal(requestBody)
	if err != nil {
		return SemanticEvaluation{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chatEndpoint, bytes.NewReader(encoded))
	if err != nil {
		return SemanticEvaluation{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if m.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+m.BearerToken)
	}
	client := m.Client
	if client == nil {
		client = &http.Client{Timeout: time.Duration(settings.TimeoutSeconds) * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return SemanticEvaluation{}, fmt.Errorf("semantic model call failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return SemanticEvaluation{}, fmt.Errorf("semantic model returned HTTP %d", resp.StatusCode)
	}
	var response struct {
		Message struct {
			Content string `json:"content"`
		} `json:"message"`
		Done  bool   `json:"done"`
		Error string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxSemanticResponse)).Decode(&response); err != nil {
		return SemanticEvaluation{}, errors.New("semantic model response was not valid JSON")
	}
	if response.Error != "" || !response.Done {
		return SemanticEvaluation{}, errors.New("semantic model did not complete evaluation")
	}
	return semanticEvaluationFromContent(response.Message.Content, m.Model, settings)
}

func semanticAnalysisFromContent(content, model string, settings SemanticSettings) (Analysis, error) {
	evaluation, err := semanticEvaluationFromContent(content, model, settings)
	return evaluation.Analysis, err
}

func semanticEvaluationFromContent(content, model string, settings SemanticSettings) (SemanticEvaluation, error) {
	var assessment SemanticAssessment
	decoder := json.NewDecoder(strings.NewReader(content))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&assessment); err != nil {
		return SemanticEvaluation{}, errors.New("semantic model output did not match the Guardrail schema")
	}
	if err := validateSemanticAssessment(&assessment); err != nil {
		return SemanticEvaluation{}, err
	}
	abstain := assessment.Abstain || assessment.Confidence < 0.35
	label := assessment.Label
	if abstain {
		label = "Unclear intent"
	}
	intent, err := normalizeInferredIntent(&IntentAssessment{Label: label, Origin: "inferred", Confidence: assessment.Confidence, ModelVersion: model})
	if err != nil {
		return SemanticEvaluation{}, err
	}
	intent.Abstained = abstain
	intent.EvaluatedAt = time.Now().UTC()
	analysis := Analysis{Findings: make([]Finding, 0), Intent: intent}
	analysis.Findings = append(analysis.Findings, buildSemanticFindings(&assessment, settings.FindingConfidence)...)
	return SemanticEvaluation{Analysis: analysis, Assessment: assessment}, nil
}
