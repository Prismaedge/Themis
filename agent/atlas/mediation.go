// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package atlas

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Prismaedge/Atlas/agent/internal/capture"
)

// MediationObserver converts Pipelock's native capture records into privacy-safe
// Atlas evidence. Body samples, matched text, tool arguments, and wire payloads
// are deliberately never copied.
type MediationObserver struct {
	Engine  *Engine
	OnError func(error)
	mu      sync.Mutex
	seen    map[string]struct{}
}

type observedRecord struct {
	surface     string
	subsurface  string
	transport   string
	sessionID   string
	requestID   string
	request     capture.CaptureRequest
	findings    []capture.Finding
	rawFindings []capture.Finding
	action      string
	text        string
}

func (o *MediationObserver) ObserveURLVerdict(ctx context.Context, rec *capture.URLVerdictRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceURL, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, rawFindings: rec.RawFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) ObserveResponseVerdict(ctx context.Context, rec *capture.ResponseVerdictRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceResponse, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, rawFindings: rec.RawFindings, action: rec.EffectiveAction, text: string(rec.WirePayload)})
}
func (o *MediationObserver) ObserveDLPVerdict(ctx context.Context, rec *capture.DLPVerdictRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceDLP, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, rawFindings: rec.RawFindings, action: rec.EffectiveAction, text: rec.ScannerInput})
}
func (o *MediationObserver) ObserveCEEVerdict(ctx context.Context, rec *capture.CEERecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceCEE, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, rawFindings: rec.RawFindings, action: rec.EffectiveAction})
}
func (o *MediationObserver) ObserveToolPolicyVerdict(ctx context.Context, rec *capture.ToolPolicyRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceToolPolicy, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, rawFindings: rec.RawFindings, action: rec.EffectiveAction, text: rec.Request.ToolArgsJSON})
}
func (o *MediationObserver) ObserveToolScanVerdict(ctx context.Context, rec *capture.ToolScanRecord) {
	o.export(ctx, observedRecord{surface: capture.SurfaceToolScan, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, request: rec.Request, findings: rec.EffectiveFindings, rawFindings: rec.RawFindings, action: rec.EffectiveAction, text: rec.Request.ToolArgsJSON})
}
func (o *MediationObserver) Close() error { return nil }

func (o *MediationObserver) export(ctx context.Context, record observedRecord) {
	if o.Engine == nil {
		return
	}
	if o.duplicate(record) {
		return
	}
	flow := Flow{ID: record.requestID, SessionID: record.sessionID, URL: record.request.URL, Transport: mediatedTransport(record.transport, record.subsurface), Direction: DirectionOutbound, Text: record.text}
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
		Coverage: Coverage{Mediated: true, ContentInspected: record.surface != capture.SurfaceURL, Note: "Pipelock native mediation with redacted conversation export"},
	}
	deepAnalysis := analysisEligible(record, attribution)
	if deepAnalysis && len(o.Engine.analyzers) > 0 {
		o.Engine.runAnalyzers(ctx, flow, attribution, &decision)
	}
	if o.Engine.observeOnly {
		decision.Verdict = VerdictAllow
		for index := range decision.Findings {
			decision.Findings[index].Action = "observe"
		}
	}
	event := Event{EventID: randomID("evt"), Decision: decision}
	if o.Engine.includeRedactedContent && deepAnalysis {
		redactionFindings := append(append([]capture.Finding(nil), record.rawFindings...), record.findings...)
		redactedSource := redactMatchedContent(record.text, redactionFindings)
		redacted, _, err := applyRedactions(redactedSource, collectRedactions(&decision))
		if err != nil {
			event.RedactedText = "[Content withheld: redaction failed]"
		} else {
			event.RedactedText = redacted
		}
	}
	if err := o.Engine.ExportMediated(ctx, event); err != nil && o.OnError != nil {
		o.OnError(err)
	}
}

func analysisEligible(record observedRecord, attribution Attribution) bool {
	if attribution.Provider == "Unclassified" || record.text == "" || len(record.text) > 256<<10 {
		return false
	}
	transport := mediatedTransport(record.transport, record.subsurface)
	if transport == TransportMCP || transport == TransportWebSocket {
		return true
	}
	switch strings.ToUpper(record.request.Method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return false
	}
}

func (o *MediationObserver) duplicate(record observedRecord) bool {
	if record.requestID == "" {
		return false
	}
	digest := sha256.Sum256([]byte(record.text))
	direction := "outbound"
	if record.surface == capture.SurfaceResponse {
		direction = "inbound"
	}
	key := record.requestID + "\x00" + direction + "\x00" + string(digest[:])
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.seen) >= 10000 {
		o.seen = make(map[string]struct{})
	}
	if o.seen == nil {
		o.seen = make(map[string]struct{})
	}
	if _, exists := o.seen[key]; exists {
		return true
	}
	o.seen[key] = struct{}{}
	return false
}

func redactMatchedContent(text string, findings []capture.Finding) string {
	for _, finding := range findings {
		if finding.MatchText != "" {
			text = strings.ReplaceAll(text, finding.MatchText, "[ATLAS_REDACTED]")
		}
	}
	return text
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
