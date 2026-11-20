// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package atlas

import (
	"context"
	"net/url"
	"strings"
	"time"

	"github.com/Prismaedge/Atlas/agent/internal/capture"
)

// MediationObserver converts Pipelock's native capture records into privacy-safe
// Atlas evidence. Body samples, matched text, tool arguments, and wire payloads
// are deliberately never copied.
type MediationObserver struct {
	Engine  *Engine
	OnError func(error)
}

type observedRecord struct {
	surface    string
	subsurface string
	transport  string
	sessionID  string
	requestID  string
	request    capture.CaptureRequest
	findings   []capture.Finding
	action     string
}

func (o *MediationObserver) ObserveURLVerdict(ctx context.Context, rec *capture.URLVerdictRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceURL, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) ObserveResponseVerdict(ctx context.Context, rec *capture.ResponseVerdictRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceResponse, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) ObserveDLPVerdict(ctx context.Context, rec *capture.DLPVerdictRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceDLP, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) ObserveCEEVerdict(ctx context.Context, rec *capture.CEERecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceCEE, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) ObserveToolPolicyVerdict(ctx context.Context, rec *capture.ToolPolicyRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceToolPolicy, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) ObserveToolScanVerdict(ctx context.Context, rec *capture.ToolScanRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceToolScan, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) Close() error { return nil }

func (o *MediationObserver) export(ctx context.Context, record observedRecord) {
	if o.Engine == nil {
		return
	}
	flow := Flow{ID: record.requestID, SessionID: record.sessionID, URL: record.request.URL, Transport: mediatedTransport(record.transport, record.subsurface), Direction: DirectionOutbound}
	if record.surface == capture.SurfaceResponse {
		flow.Direction = DirectionInbound
	}
	if parsed, err := url.Parse(record.request.URL); err == nil {
		flow.Host = parsed.Hostname()
	}
	attribution := attributeFlow(flow, o.Engine.approved)
	verdict := VerdictAllow
	if strings.EqualFold(record.action, capture.ActionBlock) {
		verdict = VerdictBlock
	}
	if strings.EqualFold(record.action, "strip") {
		verdict = VerdictRedact
	}
	decision := Decision{
		ID: record.requestID, SessionID: record.sessionID, Verdict: verdict,
		Transport: flow.Transport, Direction: flow.Direction, Attribution: attribution,
		Findings: mediatedFindings(record.findings), CreatedAt: time.Now().UTC(),
		Coverage: Coverage{Mediated: true, ContentInspected: record.surface != capture.SurfaceURL, Note: "Pipelock native mediation; raw content withheld from Atlas evidence"},
	}
	event := Event{EventID: randomID("evt"), Decision: decision}
	if err := o.Engine.ExportMediated(ctx, event); err != nil && o.OnError != nil {
		o.OnError(err)
	}
}

func mediatedTransport(transport, subsurface string) Transport {
	value := strings.ToLower(transport + " " + subsurface)
	if strings.Contains(value, "websocket") {
		return TransportWebSocket
	}
	if strings.Contains(value, "mcp") {
		return TransportMCP
	}
	return TransportHTTP
}

func mediatedFindings(found []capture.Finding) []Finding {
	findings := make([]Finding, 0, len(found))
	for _, item := range found {
		kind := item.Kind
		switch item.Kind {
		case capture.KindDLP, capture.KindURL, capture.KindContentEntropy, capture.KindAddressProtection:
			kind = "secret_or_dlp"
		case capture.KindInjection, capture.KindRedirect:
			kind = "prompt_injection"
		case capture.KindToolPoison, capture.KindToolDrift:
			kind = "tool_poison"
		}
		ruleID := item.PatternName
		if ruleID == "" {
			ruleID = item.PolicyRule
		}
		if ruleID == "" {
			ruleID = item.ToolName
		}
		severity := item.Severity
		if severity == "" {
			severity = "high"
		}
		action := item.Action
		if action == "" {
			action = "block"
		}
		findings = append(findings, Finding{Source: "pipelock", Kind: kind, RuleID: ruleID, Severity: severity, Action: action, Description: "Pipelock mediation finding; matched content withheld"})
	}
	return findings
}
