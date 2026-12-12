// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

// MediationObserver converts Pipelock's native capture records into privacy-safe
// Themis evidence. Body samples, matched text, tool arguments, and wire payloads
// are deliberately never copied.
type MediationObserver struct {
	Engine              *Engine
	OnError             func(error)
	GatewayMode         bool
	OnConnection        func(ConnectionRecord)
	MetadataInterval    time.Duration
	ObservationInterval time.Duration
	mu                  sync.Mutex
	metadataSeen        map[string]time.Time
	observationSeen     map[string]time.Time
	seen                map[string]struct{}
	seenMatches         map[string]struct{}
	sessionsByRequest   map[string]string
	pendingGemini       map[string][]deferredGeminiMessage
}

type deferredGeminiMessage struct {
	record   observedRecord
	message  geminiMessage
	queuedAt time.Time
}

type observedRecord struct {
	surface     string
	subsurface  string
	transport   string
	sessionID   string
	requestID   string
	provider    string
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
	findings := rec.EffectiveFindings
	if len(findings) == 0 {
		// Existing body-scan producers retain post-scanner findings in RawFindings
		// and do not populate a separate effective subset. Preserve that evidence
		// rather than silently discarding attachments and DLP observations.
		findings = rec.RawFindings
	}
	o.export(ctx, observedRecord{surface: capture.SurfaceDLP, subsurface: rec.Subsurface, transport: rec.Transport, sessionID: rec.SessionID, requestID: rec.RequestID, provider: rec.Provider, request: rec.Request, findings: findings, rawFindings: rec.RawFindings, action: rec.EffectiveAction, text: rec.ScannerInput})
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
	for _, pending := range o.expireGeminiPending() {
		pending.message.sessionID = "gemini:" + pending.message.channelID
		o.exportOne(ctx, pending.record, pending.message)
	}
	messages := decodeGeminiMessages(record)
	if len(messages) == 0 {
		messages = decodeCopilotMessages(record)
	}
	if len(messages) == 0 {
		direction := DirectionOutbound
		if record.surface == capture.SurfaceResponse {
			direction = DirectionInbound
		}
		messages = []geminiMessage{{sessionID: record.sessionID, requestID: record.requestID, direction: direction, text: record.text}}
	}
	for _, message := range messages {
		if message.deferSession {
			geminiProcessTrace(record, "defer", len(message.text))
			o.deferGeminiMessage(record, message)
			continue
		}
		if message.channelID != "" && message.sessionID != "" {
			pending := o.takeGeminiPending(message.channelID, message.sessionID)
			geminiProcessTrace(record, "flush", len(pending))
			for _, pending := range pending {
				o.exportOne(ctx, pending.record, pending.message)
			}
		}
		o.exportOne(ctx, record, message)
	}
}

func (o *MediationObserver) deferGeminiMessage(record observedRecord, message geminiMessage) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.pendingGemini == nil {
		o.pendingGemini = make(map[string][]deferredGeminiMessage)
	}
	pending := o.pendingGemini[message.channelID]
	for _, existing := range pending {
		if existing.message.requestID == message.requestID && existing.message.text == message.text {
			return
		}
	}
	if len(pending) >= 4 {
		pending = pending[len(pending)-3:]
	}
	o.pendingGemini[message.channelID] = append(pending, deferredGeminiMessage{record: record, message: message, queuedAt: time.Now()})
}

func (o *MediationObserver) takeGeminiPending(channel, session string) []deferredGeminiMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	pending := o.pendingGemini[channel]
	delete(o.pendingGemini, channel)
	for index := range pending {
		pending[index].message.sessionID = session
		pending[index].message.deferSession = false
	}
	return pending
}

func (o *MediationObserver) expireGeminiPending() []deferredGeminiMessage {
	o.mu.Lock()
	defer o.mu.Unlock()
	var expired []deferredGeminiMessage
	cutoff := time.Now().Add(-2 * time.Minute)
	for channel, pending := range o.pendingGemini {
		remaining := pending[:0]
		for _, item := range pending {
			if item.queuedAt.Before(cutoff) {
				expired = append(expired, item)
			} else {
				remaining = append(remaining, item)
			}
		}
		if len(remaining) == 0 {
			delete(o.pendingGemini, channel)
		} else {
			o.pendingGemini[channel] = remaining
		}
	}
	return expired
}

func (o *MediationObserver) exportOne(ctx context.Context, record observedRecord, message geminiMessage) {
	duplicate := o.duplicate(record, message)
	geminiProcessTrace(record, "export", len(message.text), traceFlag(message.conversation), traceFlag(duplicate))
	if duplicate {
		return
	}
	requestID := message.requestID
	if requestID == "" {
		requestID = record.requestID
	}
	flow := Flow{ID: requestID, SessionID: o.conversationSession(record, message), URL: record.request.URL, Transport: mediatedTransport(record.transport, record.subsurface), Direction: message.direction, Text: message.text, ToolMethod: record.request.MCPMethod, ServiceName: record.request.MCPServerName, IdentitySource: record.request.MCPServerIdentitySource}
	if parsed, err := url.Parse(record.request.URL); err == nil {
		flow.Host = parsed.Hostname()
	}
	attribution := attributeFlow(flow, o.Engine.approved)
	if record.provider != "" {
		attribution = Attribution{Provider: record.provider, ServiceName: record.provider, Channel: "web_or_api", Evidence: "copilot_resumable_upload", Confidence: 0.98, ShadowAI: !o.Engine.approved[record.provider]}
	}
	verdict := VerdictAllow
	if strings.EqualFold(record.action, capture.ActionBlock) {
		verdict = VerdictBlock
	}
	if strings.EqualFold(record.action, "strip") {
		verdict = VerdictRedact
	}
	createdAt := time.Now().UTC()
	if !message.occurredAt.IsZero() {
		createdAt = message.occurredAt.UTC()
	}
	note := "Pipelock native mediation with redacted conversation export"
	if message.conversation {
		note = "Decoded AI chat with redacted conversation export"
	}
	decision := Decision{
		ID: requestID, SessionID: flow.SessionID, Verdict: verdict,
		Transport: flow.Transport, Direction: flow.Direction, Attribution: attribution,
		Host: flow.Host, ToolMethod: flow.ToolMethod,
		Findings: mediatedFindings(record.findings), CreatedAt: createdAt,
		Coverage: Coverage{Mediated: true, ContentInspected: record.surface != capture.SurfaceURL, Note: note, SkipEnrichment: message.conversation && message.direction == DirectionInbound && !message.final && isCopilotMediation(record)},
	}
	if message.conversation && message.direction == DirectionOutbound && message.text != "" {
		decision.ContentFingerprint = BrowserPromptFingerprint(message.text)
	}
	if attribution.Provider == "Unclassified" && !message.conversation && len(decision.Findings) == 0 {
		return
	}
	deepAnalysis := analysisEligible(record, attribution)
	if message.conversation {
		deepAnalysis = message.text != "" && len(message.text) <= 256<<10
	}
	if !message.conversation {
		for _, finding := range decision.Findings {
			if finding.Attachment != nil {
				// Structured artifact inspection is complete at the proxy boundary.
				// Never run text analyzers over raw archives or export their bytes as
				// redacted conversation content.
				deepAnalysis = false
				break
			}
		}
	}
	if deepAnalysis && len(o.Engine.analyzers) > 0 {
		o.Engine.runAnalyzers(ctx, flow, attribution, &decision)
		if message.conversation {
			decision.Findings = o.dedupConversationMatches(flow, decision.Findings)
		}
	}
	if o.Engine.observeOnly {
		decision.Verdict = VerdictAllow
		for index := range decision.Findings {
			decision.Findings[index].Action = "observe"
		}
	}
	event := Event{EventID: randomID("evt"), OccurredAt: createdAt, Decision: decision}
	if o.GatewayMode {
		event.EndpointID = GatewayEndpointID(record.sessionID)
	}
	if o.OnConnection != nil {
		o.OnConnection(gatewayConnection(event, record.sessionID, record.request.URL))
	}
	if !message.conversation && decision.Verdict == VerdictAllow && !strings.EqualFold(record.action, capture.ActionBlock) && len(decision.Findings) > 0 && !o.allowObservation(event, flow.Host) {
		return
	}
	if !message.conversation && len(decision.Findings) == 0 && !o.allowDiscoveryMetadata(event, flow.Host) {
		return
	}
	if o.Engine.includeRedactedContent && deepAnalysis {
		redactionFindings := append(append([]capture.Finding(nil), record.rawFindings...), record.findings...)
		redactedSource := redactMatchedContent(message.text, redactionFindings)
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

func (o *MediationObserver) conversationSession(record observedRecord, message geminiMessage) string {
	if !message.conversation {
		return record.sessionID
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.sessionsByRequest) >= 10000 {
		o.sessionsByRequest = make(map[string]string)
	}
	if o.sessionsByRequest == nil {
		o.sessionsByRequest = make(map[string]string)
	}
	if message.direction == DirectionOutbound && message.sessionID != "" {
		o.sessionsByRequest[record.requestID] = message.sessionID
	}
	if message.direction == DirectionInbound {
		if session := o.sessionsByRequest[record.requestID]; session != "" {
			return session
		}
	}
	if message.sessionID != "" {
		return message.sessionID
	}
	return record.sessionID
}

func analysisEligible(record observedRecord, attribution Attribution) bool {
	if attribution.Provider == "Unclassified" || record.text == "" || len(record.text) > 256<<10 {
		return false
	}
	transport := mediatedTransport(record.transport, record.subsurface)
	if transport == TransportMCP {
		return true
	}
	// Pipelock already inspects the complete stream. External analyzers are
	// reserved for security findings and decoded conversations, not telemetry.
	return len(record.findings) > 0
}

func (o *MediationObserver) duplicate(record observedRecord, message geminiMessage) bool {
	requestID := message.requestID
	if requestID == "" {
		requestID = record.requestID
	}
	if requestID == "" {
		return false
	}
	digest := sha256.Sum256([]byte(message.text))
	key := requestID + "\x00" + record.subsurface + "\x00" + string(message.direction) + "\x00" + string(digest[:])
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

func (o *MediationObserver) dedupConversationMatches(flow Flow, findings []Finding) []Finding {
	if flow.SessionID == "" || flow.ID == "" {
		return findings
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.seenMatches) >= 10000 {
		o.seenMatches = make(map[string]struct{})
	}
	if o.seenMatches == nil {
		o.seenMatches = make(map[string]struct{})
	}
	result := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		if !finding.matchScoped {
			result = append(result, finding)
			continue
		}
		// Offsets are stable when providers append cumulative response snapshots.
		// No matched value or raw conversation content is retained in this map.
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%d", flow.SessionID, flow.ID, flow.Direction, finding.Source, finding.RuleID, finding.matchStart, finding.matchEnd)
		if _, exists := o.seenMatches[key]; exists {
			continue
		}
		o.seenMatches[key] = struct{}{}
		result = append(result, finding)
	}
	return result
}

var hkidContentPattern = regexp.MustCompile(`\b[A-Z]{1,2}[0-9]{6}\([0-9A]\)`)

func redactMatchedContent(text string, findings []capture.Finding) string {
	for _, finding := range findings {
		if finding.MatchText != "" {
			text = strings.ReplaceAll(text, finding.MatchText, "[THEMIS_REDACTED]")
		}
	}
	return hkidContentPattern.ReplaceAllString(text, "[HKID_REDACTED]")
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
	structuredAttachment := false
	for _, item := range found {
		if item.Attachment != nil && item.Attachment.Format != "" && item.Attachment.Format != "txt" && item.Attachment.Format != "binary" {
			structuredAttachment = true
			break
		}
	}
	findings := make([]Finding, 0, len(found))
	for _, item := range found {
		if structuredAttachment && item.Kind == capture.KindContentEntropy {
			// A recognized archive/document already has structured inspection and
			// incomplete-coverage evidence. Its generic carrier-entropy warning is
			// redundant in the exported session; proxy metrics remain unchanged.
			continue
		}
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
		finding := Finding{Source: "pipelock", Kind: kind, RuleID: ruleID, Severity: severity, Action: action, Description: "Pipelock mediation finding; matched content withheld", AttackMappings: captureAttackMappings(item), Attachment: item.Attachment}
		if item.Attachment != nil {
			finding.MovementContext = "external_ai_upload"
			finding.DataCategories = attachmentDataCategories(item.Attachment)
			if item.Attachment.Restricted {
				finding.Sensitivity = "restricted"
				finding.Confidence = 0.95
				finding.ConfidenceBasis = "structured_attachment_detectors"
			}
		}
		findings = append(findings, finding)
	}
	return findings
}

// allowDiscoveryMetadata bounds repetitive provider/HTTP telemetry without
// suppressing conversations or security findings. Connection logs are separate
// and remain available for troubleshooting even when metadata is sampled.
func (o *MediationObserver) allowDiscoveryMetadata(event Event, host string) bool {
	interval := o.MetadataInterval
	if interval <= 0 {
		interval = 2 * time.Minute
	}
	now := time.Now().UTC()
	key := event.EndpointID + "\x00" + event.Decision.Attribution.Provider + "\x00" + host + "\x00" + event.Decision.SessionID
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.metadataSeen) >= 10000 {
		o.metadataSeen = make(map[string]time.Time)
	}
	if o.metadataSeen == nil {
		o.metadataSeen = make(map[string]time.Time)
	}
	if previous, exists := o.metadataSeen[key]; exists && now.Sub(previous) < interval {
		return false
	}
	o.metadataSeen[key] = now
	return true
}

// allowObservation coalesces repeated observation-only findings from the same
// endpoint, provider, host, session and rule. Blocks and conversations never
// use this limiter; unique observation signatures are exported immediately.
func (o *MediationObserver) allowObservation(event Event, host string) bool {
	interval := o.ObservationInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	var key strings.Builder
	key.WriteString(event.EndpointID)
	key.WriteString(event.Decision.Attribution.Provider)
	key.WriteString(host)
	key.WriteString(event.Decision.SessionID)
	for _, finding := range event.Decision.Findings {
		key.WriteString(finding.Source)
		key.WriteString(finding.Kind)
		key.WriteString(finding.RuleID)
	}
	now := time.Now().UTC()
	signature := key.String()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.observationSeen) >= 10000 {
		o.observationSeen = make(map[string]time.Time)
	}
	if o.observationSeen == nil {
		o.observationSeen = make(map[string]time.Time)
	}
	if previous, exists := o.observationSeen[signature]; exists && now.Sub(previous) < interval {
		return false
	}
	o.observationSeen[signature] = now
	return true
}

func isCopilotMediation(record observedRecord) bool {
	parsed, err := url.Parse(record.request.URL)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	return host == "substrate.office.com" || host == "copilot.com"
}
