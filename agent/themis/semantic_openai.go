// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

func (m *SemanticModel) openAIEvaluationContent(ctx context.Context, evidence []byte, settings SemanticSettings) (string, error) {
	endpoint, err := semanticChatEndpoint(m.Endpoint, "openai")
	if err != nil {
		return "", err
	}
	requestBody := map[string]any{
		"model": m.Model, "stream": false,
		"messages":    []map[string]string{{"role": "system", "content": semanticSystemPrompt}, {"role": "user", "content": string(evidence)}},
		"temperature": settings.Temperature, "seed": settings.Seed, "max_tokens": settings.NumPredict,
		"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": "themis_guardrail_assessment", "strict": true, "schema": semanticOpenAISchema(),
		}},
	}
	if isQwen3Model(m.Model) && !strings.Contains(strings.ToLower(m.Model), "-instruct-2507") {
		requestBody["chat_template_kwargs"] = map[string]any{"enable_thinking": settings.Thinking}
	}
	encoded, err := json.Marshal(requestBody)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return "", err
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
		return "", fmt.Errorf("semantic model call failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("semantic model returned HTTP %d", resp.StatusCode)
	}
	var envelope struct {
		Choices []struct {
			Message struct {
				Content          string `json:"content"`
				Refusal          string `json:"refusal"`
				ReasoningContent string `json:"reasoning_content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSemanticResponse+1))
	if err != nil {
		return "", errors.New("semantic model response could not be read")
	}
	if len(body) > maxSemanticResponse {
		return "", errors.New("semantic model response exceeded the size limit")
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return "", errors.New("semantic model response was not valid JSON")
	}
	if len(envelope.Choices) != 1 {
		return "", errors.New("semantic model did not return exactly one evaluation")
	}
	choice := envelope.Choices[0]
	if choice.FinishReason != "stop" {
		return "", errors.New("semantic model did not complete evaluation")
	}
	if strings.TrimSpace(choice.Message.Content) == "" {
		return "", errors.New("semantic model returned an empty evaluation")
	}
	if strings.TrimSpace(choice.Message.Refusal) != "" {
		return "", errors.New("semantic model refused evaluation")
	}
	if !settings.Thinking && strings.TrimSpace(choice.Message.ReasoningContent) != "" {
		return "", errors.New("semantic model returned unexpected reasoning output")
	}
	return choice.Message.Content, nil
}
