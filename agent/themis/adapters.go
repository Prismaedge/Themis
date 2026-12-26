// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

const maxAdapterResponse = 1 << 20

func adapterClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

func postJSON(ctx context.Context, client *http.Client, endpoint, token string, request, response any) error {
	body, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("call adapter: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("adapter returned HTTP %d", resp.StatusCode)
	}
	if response == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAdapterResponse))
		return nil
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, maxAdapterResponse))
	if err := decoder.Decode(response); err != nil {
		return fmt.Errorf("decode adapter response: %w", err)
	}
	return nil
}

type PresidioAnalyzer struct {
	AnalyzerURL string
	Language    string
	BearerToken string
	Client      *http.Client
	settings    atomic.Value
}

//go:embed presidio-entities.json
var presidioEntityCatalog []byte

var presidioEntityDefaults = func() map[string]string {
	var entries []struct {
		Name        string `json:"name"`
		DefaultMode string `json:"default_mode"`
	}
	if err := json.Unmarshal(presidioEntityCatalog, &entries); err != nil {
		panic(fmt.Sprintf("invalid embedded Presidio entity catalogue: %v", err))
	}
	defaults := make(map[string]string, len(entries))
	for _, entry := range entries {
		defaults[entry.Name] = entry.DefaultMode
	}
	return defaults
}()

func DefaultPresidioSettings() PresidioSettings {
	return PresidioSettings{ContextualMode: "balanced", PersonMode: "balanced", MinimumScore: 0, Entities: map[string]PresidioEntityConfig{}}
}

func validPresidioMode(mode string) bool {
	return mode == "balanced" || mode == "strict" || mode == "suppress"
}

func validPresidioScore(score float64) bool {
	return !math.IsNaN(score) && !math.IsInf(score, 0) && score >= 0 && score <= 1
}

func validEntityName(name string) bool {
	if len(name) == 0 || len(name) > 64 || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, char := range name {
		if (char < 'A' || char > 'Z') && (char < '0' || char > '9') && char != '_' {
			return false
		}
	}
	return true
}

func normalizePresidioSettings(settings PresidioSettings) (PresidioSettings, error) {
	if settings.ContextualMode == "" {
		settings.ContextualMode = "balanced"
	}
	if settings.PersonMode == "" {
		settings.PersonMode = "balanced"
	}
	for _, mode := range []string{settings.ContextualMode, settings.PersonMode} {
		if !validPresidioMode(mode) {
			return PresidioSettings{}, fmt.Errorf("unsupported Presidio mode %q", mode)
		}
	}
	if !validPresidioScore(settings.MinimumScore) {
		return PresidioSettings{}, fmt.Errorf("minimum_score must be between 0 and 1")
	}
	if len(settings.Entities) > 256 {
		return PresidioSettings{}, fmt.Errorf("too many Presidio entity overrides")
	}
	for name, config := range settings.Entities {
		if !validEntityName(name) {
			return PresidioSettings{}, fmt.Errorf("invalid Presidio entity name %q", name)
		}
		if config.Mode != "" && !validPresidioMode(config.Mode) {
			return PresidioSettings{}, fmt.Errorf("unsupported Presidio mode %q for %s", config.Mode, name)
		}
		if config.MinimumScore != nil && !validPresidioScore(*config.MinimumScore) {
			return PresidioSettings{}, fmt.Errorf("minimum_score for %s must be between 0 and 1", name)
		}
	}
	return settings, nil
}

func (settings PresidioSettings) entityConfig(name string) (string, float64) {
	mode := presidioEntityDefaults[name]
	if mode == "" {
		mode = "strict"
	}
	if name == "DATE_TIME" || name == "LOCATION" {
		mode = settings.ContextualMode
	} else if name == "PERSON" {
		mode = settings.PersonMode
	}
	score := settings.MinimumScore
	if override, exists := settings.Entities[name]; exists {
		if override.Mode != "" {
			mode = override.Mode
		}
		if override.MinimumScore != nil {
			score = *override.MinimumScore
		}
	}
	return mode, score
}

func (p *PresidioAnalyzer) Configure(settings PresidioSettings) error {
	normalized, err := normalizePresidioSettings(settings)
	if err != nil {
		return err
	}
	p.settings.Store(normalized)
	return nil
}

func (p *PresidioAnalyzer) CurrentSettings() PresidioSettings {
	if value := p.settings.Load(); value != nil {
		return value.(PresidioSettings)
	}
	return DefaultPresidioSettings()
}

func (p *PresidioAnalyzer) Name() string { return "presidio" }

func (p *PresidioAnalyzer) Analyze(ctx context.Context, flow Flow, _ Attribution) (Analysis, error) {
	if flow.Text == "" {
		return Analysis{}, nil
	}
	settings := p.CurrentSettings()
	language := p.Language
	if language == "" {
		language = "en"
	}
	client := p.Client
	if client == nil {
		client = adapterClient()
	}
	var matches []struct {
		EntityType string  `json:"entity_type"`
		Start      int     `json:"start"`
		End        int     `json:"end"`
		Score      float64 `json:"score"`
	}
	request := map[string]any{"text": flow.Text, "language": language}
	endpoint := strings.TrimSuffix(p.AnalyzerURL, "/") + "/analyze"
	if err := postJSON(ctx, client, endpoint, p.BearerToken, request, &matches); err != nil {
		return Analysis{}, err
	}
	analysis := Analysis{}
	for _, match := range matches {
		mode, minimumScore := settings.entityConfig(match.EntityType)
		if match.Score < minimumScore {
			continue
		}
		if mode == "suppress" {
			continue
		}
		if mode == "balanced" {
			severity := "low"
			if match.EntityType == "PERSON" {
				severity = "medium"
			}
			finding := Finding{
				Source: p.Name(), Kind: "pii", RuleID: match.EntityType, Severity: severity,
				Action: "observe", Description: "Contextual Presidio finding; no redaction applied", Confidence: match.Score,
			}
			finding.matchStart, finding.matchEnd, finding.matchScoped = match.Start, match.End, true
			analysis.Findings = append(analysis.Findings, finding)
			continue
		}
		analysis.Redactions = append(analysis.Redactions, Redaction{Start: match.Start, End: match.End, Entity: match.EntityType})
		finding := Finding{
			Source: p.Name(), Kind: "pii", RuleID: match.EntityType, Severity: "high",
			Action: string(VerdictRedact), Description: "Presidio detected PII; value withheld", Confidence: match.Score,
		}
		finding.matchStart, finding.matchEnd, finding.matchScoped = match.Start, match.End, true
		analysis.Findings = append(analysis.Findings, finding)
	}
	return analysis, nil
}

type GuardrailAnalyzer struct {
	URL         string
	BearerToken string
	Client      *http.Client
	Timeout     time.Duration
}

func (g *GuardrailAnalyzer) Name() string { return "ai_guardrail" }

func (g *GuardrailAnalyzer) AnalysisTimeout() time.Duration { return g.Timeout }

func (g *GuardrailAnalyzer) Analyze(ctx context.Context, flow Flow, attribution Attribution) (Analysis, error) {
	client := g.Client
	if client == nil {
		if g.Timeout > 0 {
			client = &http.Client{Timeout: g.Timeout}
		} else {
			client = adapterClient()
		}
	}
	request := GuardrailRequest{
		Text: flow.Text, Turn: flow.Turn, Transport: flow.Transport, Direction: flow.Direction,
		SessionID: flow.SessionID, Host: flow.Host, ToolMethod: flow.ToolMethod,
		ServiceName: flow.ServiceName, IdentitySource: flow.IdentitySource,
		Attribution: attribution, EvidenceFindings: flow.EvidenceFindings,
		PolicyHash: flow.PolicyHash, EvaluationMode: "shadow",
	}
	var response struct {
		Action   string            `json:"action"`
		Findings []Finding         `json:"findings"`
		Intent   *IntentAssessment `json:"intent"`
		Message  string            `json:"message"`
	}
	if err := postJSON(ctx, client, g.URL, g.BearerToken, request, &response); err != nil {
		return Analysis{}, err
	}
	intent, err := normalizeInferredIntent(response.Intent)
	if err != nil {
		return Analysis{}, err
	}
	for i := range response.Findings {
		response.Findings[i].Source = g.Name()
		response.Findings[i].AttackMappings = externalAttackMappings(response.Findings[i].AttackMappings, "guardrail_inferred")
		if response.Findings[i].Action == "" {
			response.Findings[i].Action = response.Action
		}
	}
	if response.Action == string(VerdictBlock) && len(response.Findings) == 0 {
		response.Findings = append(response.Findings, Finding{Source: g.Name(), Kind: "guardrail", Severity: "high", Action: response.Action, Description: "AI Guardrail blocked the flow"})
	}
	return Analysis{Findings: response.Findings, Intent: intent}, nil
}

type HTTPEvidenceSink struct {
	SinkName    string
	URL         string
	BearerToken string
	Client      *http.Client
	Envelope    func(Event) (any, error)
}

func (s *HTTPEvidenceSink) Name() string {
	if s.SinkName == "" {
		return "http_evidence"
	}
	return s.SinkName
}

func (s *HTTPEvidenceSink) Record(ctx context.Context, event Event) error {
	client := s.Client
	if client == nil {
		client = adapterClient()
	}
	payload := any(event)
	if s.Envelope != nil {
		envelope, err := s.Envelope(event)
		if err != nil {
			return fmt.Errorf("evidence envelope creation failed")
		}
		payload = envelope
	}
	return postJSON(ctx, client, s.URL, s.BearerToken, payload, nil)
}
