// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/redact"
)

type SemanticSensor struct {
	ExtensionID       string    `json:"extension_id"`
	ExtensionVersion  string    `json:"extension_version"`
	AgentVersion      string    `json:"agent_version"`
	Health            string    `json:"health"`
	PolicyStatus      string    `json:"policy_status"`
	LastObservationAt time.Time `json:"last_observation_at,omitempty"`
}

type SemanticConversation struct {
	ConversationID string    `json:"conversation_id"`
	TurnID         string    `json:"turn_id"`
	Complete       bool      `json:"complete"`
	CollectedAt    time.Time `json:"collected_at"`
}

type SemanticRedaction struct {
	Status        string   `json:"status"`
	ScanCompleted bool     `json:"scan_completed"`
	Categories    []string `json:"categories"`
}

type SemanticAttachment struct {
	ArtifactID       string `json:"artifact_id"`
	MediaType        string `json:"media_type"`
	SizeBytes        int    `json:"size_bytes"`
	ContentSHA256    string `json:"content_sha256"`
	ExtractionStatus string `json:"extraction_status"`
}

type SemanticContent struct {
	Mode               string               `json:"mode"`
	Text               string               `json:"text"`
	OutboundText       string               `json:"outbound_text"`
	InboundText        string               `json:"inbound_text"`
	Language           string               `json:"language"`
	TextSHA256         string               `json:"text_sha256"`
	RawContentApproved bool                 `json:"raw_content_approved"`
	ApprovalReference  string               `json:"approval_reference,omitempty"`
	RetentionSeconds   int                  `json:"retention_seconds"`
	Redaction          SemanticRedaction    `json:"redaction"`
	Attachments        []SemanticAttachment `json:"attachments"`
}

type SemanticContext struct {
	Host          string    `json:"host"`
	Action        string    `json:"action"`
	Direction     string    `json:"direction"`
	LocalFindings []Finding `json:"local_findings,omitempty"`
}

type SemanticAnalysisOptions struct {
	Engines        []string  `json:"engines"`
	EvaluationMode string    `json:"evaluation_mode"`
	RequestedAt    time.Time `json:"requested_at"`
	TimeoutSeconds int       `json:"timeout_seconds"`
}

type SemanticAnalysisRequest struct {
	SchemaVersion string                  `json:"schema_version"`
	AnalysisID    string                  `json:"analysis_id"`
	EndpointID    string                  `json:"endpoint_id"`
	EndpointUser  string                  `json:"endpoint_user,omitempty"`
	OccurredAt    time.Time               `json:"occurred_at"`
	Provider      string                  `json:"provider"`
	Sensor        SemanticSensor          `json:"sensor"`
	PolicyHash    string                  `json:"policy_hash"`
	Conversation  SemanticConversation    `json:"conversation"`
	Context       SemanticContext         `json:"context"`
	Content       SemanticContent         `json:"content"`
	Analysis      SemanticAnalysisOptions `json:"analysis"`
}

// RedactSemanticText applies the complete Pipelock redaction registry to one
// text value. The JSON wrapper is only an in-memory transport for the existing
// scalar walker; it does not change the submitted conversation structure.
func RedactSemanticText(text string) (string, []string, error) {
	if strings.TrimSpace(text) == "" {
		return "", nil, fmt.Errorf("semantic text is required")
	}
	payload, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return "", nil, fmt.Errorf("prepare semantic redaction")
	}
	rewritten, report, err := redact.RewriteJSON(payload, redact.NewDefaultMatcher(), redact.NewRedactor(), redact.Limits{MaxBodyBytes: len(payload) + 1024})
	if err != nil {
		return "", nil, fmt.Errorf("semantic redaction failed")
	}
	var output struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(rewritten, &output); err != nil {
		return "", nil, fmt.Errorf("decode semantic redaction")
	}
	categories := make([]string, 0, len(report.ByClass))
	for class := range report.ByClass {
		categories = append(categories, string(class))
	}
	sort.Strings(categories)
	return output.Text, categories, nil
}
