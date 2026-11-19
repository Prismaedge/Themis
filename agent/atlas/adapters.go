// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package atlas

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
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
}

func (p *PresidioAnalyzer) Name() string { return "presidio" }

func (p *PresidioAnalyzer) Analyze(ctx context.Context, flow Flow, _ Attribution) (Analysis, error) {
	if flow.Text == "" {
		return Analysis{}, nil
	}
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
		analysis.Redactions = append(analysis.Redactions, Redaction{Start: match.Start, End: match.End, Entity: match.EntityType})
		analysis.Findings = append(analysis.Findings, Finding{
			Source: p.Name(), Kind: "pii", RuleID: match.EntityType, Severity: "high",
			Action: string(VerdictRedact), Description: "Presidio detected PII; value withheld", Confidence: match.Score,
		})
	}
	return analysis, nil
}

type GuardrailAnalyzer struct {
	URL         string
	BearerToken string
	Client      *http.Client
}

func (g *GuardrailAnalyzer) Name() string { return "ai_guardrail" }

func (g *GuardrailAnalyzer) Analyze(ctx context.Context, flow Flow, attribution Attribution) (Analysis, error) {
	client := g.Client
	if client == nil {
		client = adapterClient()
	}
	request := struct {
		Text        string      `json:"text"`
		Transport   Transport   `json:"transport"`
		Direction   Direction   `json:"direction"`
		SessionID   string      `json:"session_id"`
		Attribution Attribution `json:"attribution"`
	}{flow.Text, flow.Transport, flow.Direction, flow.SessionID, attribution}
	var response struct {
		Action   string    `json:"action"`
		Findings []Finding `json:"findings"`
		Message  string    `json:"message"`
	}
	if err := postJSON(ctx, client, g.URL, g.BearerToken, request, &response); err != nil {
		return Analysis{}, err
	}
	for i := range response.Findings {
		if response.Findings[i].Source == "" {
			response.Findings[i].Source = g.Name()
		}
		if response.Findings[i].Action == "" {
			response.Findings[i].Action = response.Action
		}
	}
	if response.Action == string(VerdictBlock) && len(response.Findings) == 0 {
		response.Findings = append(response.Findings, Finding{Source: g.Name(), Kind: "guardrail", Severity: "high", Action: response.Action, Description: "AI Guardrail blocked the flow"})
	}
	return Analysis{Findings: response.Findings}, nil
}

type HTTPEvidenceSink struct {
	SinkName    string
	URL         string
	BearerToken string
	Client      *http.Client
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
	return postJSON(ctx, client, s.URL, s.BearerToken, event, nil)
}
