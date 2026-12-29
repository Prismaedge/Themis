// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

// Package themis provides one inspection boundary for mediated AI traffic.
package themis

import (
	"context"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/attachment"
)

type Transport string

const (
	TransportHTTP      Transport = "http"
	TransportMCP       Transport = "mcp"
	TransportWebSocket Transport = "websocket"
	TransportClipboard Transport = "clipboard"
	TransportUSB       Transport = "usb"
	TransportFile      Transport = "file"
	TransportPrint     Transport = "print"
	TransportDesktop   Transport = "desktop"
)

type Direction string

const (
	DirectionOutbound Direction = "outbound"
	DirectionInbound  Direction = "inbound"
)

type Verdict string

const (
	VerdictAllow  Verdict = "allow"
	VerdictBlock  Verdict = "block"
	VerdictRedact Verdict = "redact"
)

type LocalPeer struct {
	ProcessID   int    `json:"process_id,omitempty"`
	ProcessName string `json:"process_name,omitempty"`
	Username    string `json:"username,omitempty"`
}

// ConversationTurn contains one correlated user/model exchange. Text is always
// sourced from redacted evidence; intermediate streaming chunks are excluded.
type ConversationTurn struct {
	OutboundText   string `json:"outbound_text"`
	InboundText    string `json:"inbound_text,omitempty"`
	Complete       bool   `json:"complete"`
	OutboundEvents int    `json:"outbound_events"`
	InboundEvents  int    `json:"inbound_events"`
}

type Flow struct {
	ID                    string            `json:"id,omitempty"`
	SessionID             string            `json:"session_id,omitempty"`
	Transport             Transport         `json:"transport"`
	Direction             Direction         `json:"direction"`
	URL                   string            `json:"url,omitempty"`
	Host                  string            `json:"host,omitempty"`
	Text                  string            `json:"text,omitempty"`
	Turn                  *ConversationTurn `json:"turn,omitempty"`
	Peer                  LocalPeer         `json:"peer,omitempty"`
	ToolMethod            string            `json:"tool_method,omitempty"`
	ServiceName           string            `json:"service_name,omitempty"`
	IdentitySource        string            `json:"identity_source,omitempty"`
	EvidenceFindings      []Finding         `json:"evidence_findings,omitempty"`
	DestinationCategories []string          `json:"destination_categories,omitempty"`
	PasswordReuseVerified bool              `json:"password_reuse_verified,omitempty"`
	PolicyHash            string            `json:"policy_hash,omitempty"`
	Activity              *Activity         `json:"activity,omitempty"`
}

// GuardrailRequest is the wire contract between AI Firewall and the independent
// Guardrail boundary. It carries safe context, never raw URL paths or queries.
type GuardrailRequest struct {
	Text             string            `json:"text"`
	Turn             *ConversationTurn `json:"turn,omitempty"`
	Transport        Transport         `json:"transport"`
	Direction        Direction         `json:"direction"`
	SessionID        string            `json:"session_id"`
	Host             string            `json:"host,omitempty"`
	ToolMethod       string            `json:"tool_method,omitempty"`
	ServiceName      string            `json:"service_name,omitempty"`
	IdentitySource   string            `json:"identity_source,omitempty"`
	Attribution      Attribution       `json:"attribution"`
	EvidenceFindings []Finding         `json:"evidence_findings,omitempty"`
	PolicyHash       string            `json:"policy_hash,omitempty"`
	EvaluationMode   string            `json:"evaluation_mode"`
}

func (request GuardrailRequest) ToFlow() Flow {
	return Flow{
		Text: request.Text, Turn: request.Turn, Transport: request.Transport, Direction: request.Direction,
		SessionID: request.SessionID, Host: request.Host, ToolMethod: request.ToolMethod,
		ServiceName: request.ServiceName, IdentitySource: request.IdentitySource,
		EvidenceFindings: request.EvidenceFindings, PolicyHash: request.PolicyHash,
	}
}

type Attribution struct {
	Provider       string  `json:"provider"`
	Channel        string  `json:"channel"`
	Evidence       string  `json:"evidence"`
	Confidence     float64 `json:"confidence"`
	ShadowAI       bool    `json:"shadow_ai"`
	ServiceName    string  `json:"service_name,omitempty"`
	IdentitySource string  `json:"identity_source,omitempty"`
}

type AttackMapping struct {
	Framework         string  `json:"framework"`
	TechniqueID       string  `json:"technique_id"`
	TechniqueName     string  `json:"technique_name,omitempty"`
	MappingOrigin     string  `json:"mapping_origin"`
	MappingConfidence float64 `json:"mapping_confidence,omitempty"`
	AttackVersion     string  `json:"attack_version,omitempty"`
}

type IntentAssessment struct {
	Label        string    `json:"label"`
	Origin       string    `json:"origin"`
	Confidence   float64   `json:"confidence"`
	Basis        string    `json:"basis,omitempty"`
	ModelVersion string    `json:"model_version,omitempty"`
	Abstained    bool      `json:"abstained,omitempty"`
	EvaluatedAt  time.Time `json:"evaluated_at,omitempty"`
}

type Finding struct {
	Source          string               `json:"source"`
	Kind            string               `json:"kind"`
	RuleID          string               `json:"rule_id,omitempty"`
	Severity        string               `json:"severity"`
	Action          string               `json:"action"`
	Description     string               `json:"description"`
	Confidence      float64              `json:"confidence,omitempty"`
	DataCategories  []string             `json:"data_categories,omitempty"`
	MatchCount      int                  `json:"match_count,omitempty"`
	Sensitivity     string               `json:"sensitivity,omitempty"`
	MovementContext string               `json:"movement_context,omitempty"`
	ConfidenceBasis string               `json:"confidence_basis,omitempty"`
	PolicyVersion   string               `json:"policy_version,omitempty"`
	AttackMappings  []AttackMapping      `json:"attack_mappings,omitempty"`
	Attachment      *attachment.Evidence `json:"attachment,omitempty"`
	matchStart      int
	matchEnd        int
	matchScoped     bool
}

// PresidioSettings controls only contextual entity handling. Direct identifiers
// such as credentials, government IDs, payment cards, and health identifiers
// always retain their existing high-severity detection and redaction behavior.
type PresidioSettings struct {
	ContextualMode string                          `json:"contextual_mode"`
	PersonMode     string                          `json:"person_mode"`
	MinimumScore   float64                         `json:"minimum_score"`
	Entities       map[string]PresidioEntityConfig `json:"entities,omitempty"`
}

// PresidioEntityConfig overrides the global defaults for one entity. A nil
// MinimumScore inherits the global threshold while an explicit zero is valid.
type PresidioEntityConfig struct {
	Mode         string   `json:"mode,omitempty"`
	MinimumScore *float64 `json:"minimum_score,omitempty"`
}

type Redaction struct {
	Start  int    `json:"start"`
	End    int    `json:"end"`
	Entity string `json:"entity"`
}

type Coverage struct {
	Mediated         bool   `json:"mediated"`
	ContentInspected bool   `json:"content_inspected"`
	Note             string `json:"note,omitempty"`
	SkipEnrichment   bool   `json:"skip_enrichment,omitempty"`
}

// SensorEvidence describes endpoint-local sensor processing without retaining
// the source content used for classification.
type SensorEvidence struct {
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	RecordType     string `json:"record_type"`
	EventType      string `json:"event_type,omitempty"`
	BrowserFamily  string `json:"browser_family,omitempty"`
	BrowserVersion string `json:"browser_version,omitempty"`
	EntropyBand    string `json:"entropy_band,omitempty"`
	ContentBytes   int    `json:"content_bytes,omitempty"`
}

// PolicyOverride records an authorized user continuation past a signed warn
// policy. Only the justification digest and length are stored, never raw text.
type PolicyOverride struct {
	PolicyID            string    `json:"policy_id"`
	PolicyVersion       string    `json:"policy_version"`
	Actor               string    `json:"actor,omitempty"`
	ReasonCode          string    `json:"reason_code"`
	JustificationSHA256 string    `json:"justification_sha256,omitempty"`
	JustificationLength int       `json:"justification_length,omitempty"`
	DecidedAt           time.Time `json:"decided_at"`
}

type Decision struct {
	ID                    string            `json:"id"`
	SessionID             string            `json:"session_id,omitempty"`
	Verdict               Verdict           `json:"verdict"`
	Transport             Transport         `json:"transport"`
	Direction             Direction         `json:"direction"`
	Host                  string            `json:"host,omitempty"`
	DestinationCategories []string          `json:"destination_categories,omitempty"`
	ContentFingerprint    string            `json:"content_fingerprint,omitempty"`
	BrowserEvidence       *BrowserEvidence  `json:"browser_evidence,omitempty"`
	ToolMethod            string            `json:"tool_method,omitempty"`
	Attribution           Attribution       `json:"attribution"`
	Intent                *IntentAssessment `json:"intent,omitempty"`
	Sensor                *SensorEvidence   `json:"sensor,omitempty"`
	Activity              *Activity         `json:"activity,omitempty"`
	PolicyOverride        *PolicyOverride   `json:"policy_override,omitempty"`
	Findings              []Finding         `json:"findings"`
	RedactedText          string            `json:"redacted_text,omitempty"`
	Coverage              Coverage          `json:"coverage"`
	DeliveryErrors        []string          `json:"delivery_errors,omitempty"`
	CreatedAt             time.Time         `json:"created_at"`
	redactions            []Redaction
}

type Event struct {
	EventID      string    `json:"event_id"`
	EndpointID   string    `json:"endpoint_id"`
	OccurredAt   time.Time `json:"occurred_at"`
	Decision     Decision  `json:"decision"`
	RedactedText string    `json:"redacted_text,omitempty"`
	PolicyHash   string    `json:"policy_hash,omitempty"`
}

type Analysis struct {
	Findings   []Finding         `json:"findings,omitempty"`
	Redactions []Redaction       `json:"redactions,omitempty"`
	Intent     *IntentAssessment `json:"intent,omitempty"`
}

// Analyzer is an external detection boundary. Implementations must not retain
// raw content unless their own explicitly configured privacy policy permits it.
type Analyzer interface {
	Name() string
	Analyze(context.Context, Flow, Attribution) (Analysis, error)
}

// EvidenceSink receives privacy-safe events after the local verdict is final.
type EvidenceSink interface {
	Name() string
	Record(context.Context, Event) error
}
