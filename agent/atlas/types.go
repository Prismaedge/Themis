// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

// Package atlas provides one inspection boundary for mediated AI traffic.
package atlas

import (
	"context"
	"time"
)

type Transport string

const (
	TransportHTTP      Transport = "http"
	TransportMCP       Transport = "mcp"
	TransportWebSocket Transport = "websocket"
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

type Flow struct {
	ID         string    `json:"id,omitempty"`
	SessionID  string    `json:"session_id,omitempty"`
	Transport  Transport `json:"transport"`
	Direction  Direction `json:"direction"`
	URL        string    `json:"url,omitempty"`
	Host       string    `json:"host,omitempty"`
	Text       string    `json:"text,omitempty"`
	Peer       LocalPeer `json:"peer,omitempty"`
	ToolMethod string    `json:"tool_method,omitempty"`
}

type Attribution struct {
	Provider   string  `json:"provider"`
	Channel    string  `json:"channel"`
	Evidence   string  `json:"evidence"`
	Confidence float64 `json:"confidence"`
	ShadowAI   bool    `json:"shadow_ai"`
}

type Finding struct {
	Source      string  `json:"source"`
	Kind        string  `json:"kind"`
	RuleID      string  `json:"rule_id,omitempty"`
	Severity    string  `json:"severity"`
	Action      string  `json:"action"`
	Description string  `json:"description"`
	Confidence  float64 `json:"confidence,omitempty"`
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
}

type Decision struct {
	ID             string      `json:"id"`
	SessionID      string      `json:"session_id,omitempty"`
	Verdict        Verdict     `json:"verdict"`
	Transport      Transport   `json:"transport"`
	Direction      Direction   `json:"direction"`
	Attribution    Attribution `json:"attribution"`
	Findings       []Finding   `json:"findings"`
	RedactedText   string      `json:"redacted_text,omitempty"`
	Coverage       Coverage    `json:"coverage"`
	DeliveryErrors []string    `json:"delivery_errors,omitempty"`
	CreatedAt      time.Time   `json:"created_at"`
	redactions     []Redaction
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
	Findings   []Finding   `json:"findings,omitempty"`
	Redactions []Redaction `json:"redactions,omitempty"`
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
