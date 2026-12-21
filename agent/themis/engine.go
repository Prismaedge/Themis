// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/cliutil"
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/mcp"
	mcptools "github.com/Prismaedge/Themis/agent/internal/mcp/tools"
	"github.com/Prismaedge/Themis/agent/internal/rules"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

const (
	maxSessionCount = 10000
	maxWSRunes      = 65536
	retainedWSRunes = 4096
)

type Options struct {
	Mode                   string
	RulesDir               string
	EndpointID             string
	EndpointUser           string
	ApprovedProviders      []string
	Analyzers              []Analyzer
	Sinks                  []EvidenceSink
	URLVerdicts            URLVerdictProvider
	URLVerdictCacheFile    string
	AnalyzerTimeout        time.Duration
	FailClosed             bool
	IncludeRedactedContent bool
}

type sessionState struct {
	provider   string
	lastSeen   time.Time
	wsPrevious map[Direction][]rune
}

type Engine struct {
	cfg                    *config.Config
	scanner                *scanner.Scanner
	toolConfig             *mcptools.ToolScanConfig
	analyzers              []Analyzer
	sinks                  []EvidenceSink
	urlVerdicts            *urlVerdictCache
	urlVerdictCacheFile    string
	approved               map[string]bool
	endpointID             string
	endpointUser           string
	policyHash             string
	browserPolicy          BrowserPolicy
	channelPolicies        []ChannelPolicy
	channelPolicyVersion   string
	semanticPolicy         SemanticAnalysisPolicy
	policySyncStatus       string
	policyMu               sync.RWMutex
	analyzerTimeout        time.Duration
	failClosed             bool
	observeOnly            bool
	includeRedactedContent bool
	now                    func() time.Time
	mu                     sync.Mutex
	sessions               map[string]*sessionState
}

func NewEngine(opts Options) (*Engine, error) {
	cfg := config.Defaults()
	if opts.Mode != "" {
		cfg.Mode = opts.Mode
	}
	observeOnly := opts.Mode == "audit"
	if observeOnly {
		cfg.Enforce = new(bool)
	}
	var toolResult *rules.LoadResult
	if opts.RulesDir != "" {
		cfg.Rules.RulesDir = opts.RulesDir
		toolResult = rules.MergeIntoConfig(cfg, cliutil.Version)
		if len(toolResult.Errors) > 0 {
			return nil, fmt.Errorf("load signed Themis rules: %s", toolResult.Errors[0].Reason)
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate Themis policy: %w", err)
	}
	core, err := scanner.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("create Themis scanner: %w", err)
	}
	approved := make(map[string]bool, len(opts.ApprovedProviders))
	for _, provider := range opts.ApprovedProviders {
		approved[provider] = true
	}
	toolConfig := &mcptools.ToolScanConfig{Action: config.ActionBlock}
	if toolResult != nil {
		for _, rule := range toolResult.ToolPoison {
			toolConfig.ExtraPoison = append(toolConfig.ExtraPoison, &mcptools.ExtraPoisonPattern{
				Name: rule.Name, RuleID: rule.RuleID, Re: rule.Re, ScanField: rule.ScanField,
				Bundle: rule.Bundle, BundleVersion: rule.BundleVersion,
			})
		}
	}
	timeout := opts.AnalyzerTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	var verdicts *urlVerdictCache
	if opts.URLVerdicts != nil || opts.URLVerdictCacheFile != "" {
		var err error
		verdicts, err = newPersistentURLVerdictCache(opts.URLVerdicts, opts.URLVerdictCacheFile)
		if err != nil {
			return nil, fmt.Errorf("load URL verdict cache: %w", err)
		}
	}
	return &Engine{
		cfg: cfg, scanner: core, toolConfig: toolConfig, analyzers: opts.Analyzers, sinks: opts.Sinks,
		approved: approved, endpointID: opts.EndpointID, endpointUser: opts.EndpointUser, policyHash: cfg.CanonicalPolicyHash(), urlVerdicts: verdicts, urlVerdictCacheFile: opts.URLVerdictCacheFile,
		browserPolicy:   BrowserPolicy{Action: "observe", FailureMode: "fail_open", URLVerdictCacheDays: 30, URLVerdictAllowStale: true},
		analyzerTimeout: timeout, failClosed: opts.FailClosed, observeOnly: observeOnly,
		includeRedactedContent: opts.IncludeRedactedContent, now: time.Now, policySyncStatus: "unknown",
		sessions: make(map[string]*sessionState),
	}, nil
}

func (e *Engine) Close() {
	e.scanner.Close()
	for _, sink := range e.sinks {
		if closer, ok := sink.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}
}

// PolicyHash identifies the canonical active policy without exposing rule content.
func (e *Engine) PolicyHash() string {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	return e.policyHash
}

// SetPolicyHash records the version of a successfully applied signed policy.
func (e *Engine) SetPolicyHash(hash string) {
	e.policyMu.Lock()
	defer e.policyMu.Unlock()
	e.policyHash = hash
}

// ExportMediated publishes a decision produced by Pipelock's native mediation
// path through Themis evidence sinks without rescanning or retaining raw content.
func (e *Engine) ExportMediated(ctx context.Context, event Event) error {
	if event.EndpointID == "" {
		event.EndpointID = e.endpointID
	}
	if event.PolicyHash == "" {
		event.PolicyHash = e.policyHash
	}
	if event.OccurredAt.IsZero() {
		event.OccurredAt = time.Now().UTC()
	}
	event.Decision.RedactedText = ""
	var errs []error
	for _, sink := range e.sinks {
		sinkCtx, cancel := context.WithTimeout(ctx, e.analyzerTimeout)
		err := sink.Record(sinkCtx, event)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sink.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// Enrich runs only external analyzers against an already-mediated flow. It
// deliberately skips Pipelock URL, payload, protocol, and session scanning so
// the AI Firewall does not repeat work completed by the central gateway.
func (e *Engine) Enrich(ctx context.Context, flow Flow, attribution Attribution) (Analysis, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateFlow(flow); err != nil {
		return Analysis{}, err
	}
	decision := Decision{Verdict: VerdictAllow, Attribution: attribution, Findings: make([]Finding, 0)}
	e.runAnalyzers(ctx, flow, attribution, &decision)
	if e.observeOnly {
		for index := range decision.Findings {
			decision.Findings[index].Action = "observe"
		}
	}
	return Analysis{Findings: uniqueFindings(decision.Findings), Redactions: collectRedactions(&decision), Intent: decision.Intent}, nil
}

// Inspect evaluates one mediated flow. Session state, provider attribution,
// protocol-specific scanning, external analysis, redaction, and evidence export
// stay behind this boundary.
func (e *Engine) Inspect(ctx context.Context, flow Flow) (Decision, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateFlow(flow); err != nil {
		return Decision{}, err
	}
	if flow.ID == "" {
		flow.ID = randomID("flow")
	}
	if flow.SessionID == "" {
		flow.SessionID = randomID("session")
	}
	decision := Decision{
		ID: flow.ID, SessionID: flow.SessionID, Verdict: VerdictAllow,
		Transport: flow.Transport, Direction: flow.Direction,
		Attribution: attributeFlow(flow, e.approved), Findings: make([]Finding, 0),
		Coverage: Coverage{Mediated: true, ContentInspected: true,
			Note: "Only content submitted through this inspection boundary is covered."},
		CreatedAt: e.now().UTC(), RedactedText: flow.Text,
	}
	if flow.Activity != nil {
		activity := *flow.Activity
		decision.Activity = &activity
		decision.Sensor = &SensorEvidence{
			Name: "themis-native", Version: activity.SchemaName(), RecordType: "activity",
			EventType: string(activity.Channel) + "." + string(activity.Action), ContentBytes: len(flow.Text),
		}
		decision.Coverage = Coverage{Mediated: false, ContentInspected: flow.Text != "", Note: "Endpoint-local activity; enforcement depends on the channel adapter"}
		if activity.Artifact != nil {
			decision.ContentFingerprint = activity.Artifact.ContentSHA256
		}
		decision.Attribution.Channel = string(activity.Channel)
		decision.Attribution.Evidence = "normalized_activity"
		decision.Attribution.IdentitySource = flow.IdentitySource
		if decision.Attribution.Provider == "Unclassified" && activity.Provider != "" && activity.Provider != "Unclassified" {
			decision.Attribution.Provider = activity.Provider
			decision.Attribution.Confidence = 0.85
		}
	}
	e.trackSession(flow.SessionID, decision.Attribution.Provider)
	e.applyDestinationPolicies(flow, &decision)

	scanText := flow.Text
	if flow.Transport == TransportWebSocket && flow.Text != "" {
		scanText = e.websocketScanText(flow)
	}
	if decision.Verdict != VerdictBlock && flow.URL != "" {
		result := e.scanner.Scan(ctx, flow.URL)
		if !result.Allowed {
			decision.Findings = append(decision.Findings, Finding{
				Source: "pipelock", Kind: "url", RuleID: result.Scanner,
				Severity: "critical", Action: "block", Description: result.Reason, Confidence: 1,
			})
			decision.Verdict = VerdictBlock
		}
	}
	if decision.Verdict != VerdictBlock && scanText != "" {
		e.scanPayload(ctx, flow, scanText, &decision)
	}
	e.applyActivityPolicy(flow, &decision)
	if decision.Verdict != VerdictBlock {
		flow.EvidenceFindings = append(flow.EvidenceFindings, decision.Findings...)
		e.runAnalyzers(ctx, flow, decision.Attribution, &decision)
	}
	if decision.Verdict != VerdictBlock && !e.observeOnly {
		redacted, changed, err := applyRedactions(flow.Text, collectRedactions(&decision))
		if err != nil {
			decision.Verdict = VerdictBlock
			decision.Findings = append(decision.Findings, Finding{Source: "themis", Kind: "redaction", Severity: "high", Action: "block", Description: err.Error()})
		} else {
			decision.RedactedText = redacted
			if changed {
				decision.Verdict = VerdictRedact
			}
		}
	}
	if e.observeOnly {
		decision.Verdict = VerdictAllow
		decision.RedactedText = flow.Text
		for index := range decision.Findings {
			decision.Findings[index].Action = "observe"
		}
	}
	decision.Findings = uniqueFindings(decision.Findings)
	if decision.Verdict == VerdictBlock {
		decision.RedactedText = ""
	}
	e.deliver(ctx, flow, &decision)
	return decision, nil
}

func uniqueFindings(findings []Finding) []Finding {
	seen := make(map[string]bool, len(findings))
	unique := findings[:0]
	for _, finding := range findings {
		key := finding.Source + "\x00" + finding.Kind + "\x00" + finding.RuleID + "\x00" + finding.Action
		if seen[key] {
			continue
		}
		seen[key] = true
		unique = append(unique, finding)
	}
	return unique
}

func validateFlow(flow Flow) error {
	switch flow.Transport {
	case TransportHTTP, TransportMCP, TransportWebSocket, TransportClipboard, TransportUSB, TransportFile, TransportPrint, TransportDesktop:
	default:
		return fmt.Errorf("unsupported transport %q", flow.Transport)
	}
	switch flow.Direction {
	case DirectionOutbound, DirectionInbound:
	default:
		return fmt.Errorf("unsupported direction %q", flow.Direction)
	}
	if flow.URL == "" && flow.Host == "" && flow.Text == "" && flow.Activity == nil {
		return errors.New("flow requires a URL, host, text payload, or normalized activity")
	}
	if len(flow.DestinationCategories) > 16 {
		return errors.New("too many destination categories")
	}
	for _, category := range flow.DestinationCategories {
		if len(category) == 0 || len(category) > 64 || strings.ContainsAny(category, "\x00\r\n") {
			return errors.New("invalid destination category")
		}
	}
	return nil
}

func (e *Engine) scanPayload(ctx context.Context, flow Flow, text string, decision *Decision) {
	if flow.Transport == TransportMCP && flow.Direction == DirectionInbound {
		toolResult := mcptools.ScanToolsForMethodContext(ctx, []byte(text), e.scanner, e.toolConfig, flow.ToolMethod)
		if toolResult.IsToolsList {
			for _, match := range toolResult.Matches {
				for _, name := range match.ToolPoison {
					decision.Findings = append(decision.Findings, Finding{Source: "pipelock-rules", Kind: "tool_poison", RuleID: name, Severity: "high", Action: "block", Description: "MCP tool definition poisoning detected"})
				}
				for _, match := range match.Injection {
					decision.Findings = append(decision.Findings, Finding{Source: "pipelock", Kind: "prompt_injection", RuleID: match.PatternName, Severity: "high", Action: "block", Description: "MCP tool description injection detected"})
				}
			}
			if !toolResult.Clean || toolResult.ResourceLimit != "" {
				decision.Verdict = VerdictBlock
			}
		}
		verdict := mcp.ScanResponseDispatch([]byte(text), e.scanner, true, mcp.ResponseScanOptions{})
		for _, match := range verdict.Matches {
			decision.Findings = append(decision.Findings, Finding{Source: "pipelock", Kind: "prompt_injection", RuleID: match.PatternName, Severity: "high", Action: verdict.Action, Description: "MCP response injection detected"})
		}
		if !verdict.Clean && verdict.Action == config.ActionBlock {
			decision.Verdict = VerdictBlock
		}
		return
	}

	var dlp scanner.TextDLPResult
	if flow.Direction == DirectionInbound {
		dlp = e.scanner.ScanTextForDLPInbound(ctx, text)
	} else {
		dlp = e.scanner.ScanTextForDLP(ctx, text)
	}
	for _, match := range dlp.Matches {
		decision.Findings = append(decision.Findings, Finding{Source: "pipelock", Kind: "secret_or_dlp", RuleID: match.PatternName, Severity: match.Severity, Action: "block", Description: "Sensitive data detected; matched content withheld", Confidence: 1})
	}
	if !dlp.Clean || dlp.Incomplete {
		decision.Verdict = VerdictBlock
	}
	response := e.scanner.ScanResponse(ctx, text)
	if flow.Direction == DirectionOutbound {
		response = e.scanner.ScanResponseOutbound(ctx, text)
	}
	for _, match := range response.Matches {
		decision.Findings = append(decision.Findings, Finding{Source: "pipelock", Kind: "prompt_injection", RuleID: match.PatternName, Severity: "high", Action: "block", Description: "Prompt injection detected; matched content withheld"})
	}
	if !response.Clean || response.Failed() {
		decision.Verdict = VerdictBlock
	}
}

func (e *Engine) runAnalyzers(ctx context.Context, flow Flow, attribution Attribution, decision *Decision) {
	for _, analyzer := range e.analyzers {
		timeout := e.analyzerTimeout
		if custom, ok := analyzer.(interface{ AnalysisTimeout() time.Duration }); ok && custom.AnalysisTimeout() > 0 {
			timeout = custom.AnalysisTimeout()
		}
		analyzerCtx, cancel := context.WithTimeout(ctx, timeout)
		analysis, err := analyzer.Analyze(analyzerCtx, flow, attribution)
		cancel()
		if err != nil {
			action := "warn"
			severity := "low"
			if e.failClosed {
				action = "block"
				severity = "high"
				decision.Verdict = VerdictBlock
			}
			decision.Findings = append(decision.Findings, Finding{Source: analyzer.Name(), Kind: "analyzer_unavailable", Severity: severity, Action: action, Description: "External analyzer did not complete"})
			continue
		}
		decision.Findings = append(decision.Findings, analysis.Findings...)
		appendRedactions(decision, analysis.Redactions)
		if decision.Intent == nil && analysis.Intent != nil {
			decision.Intent = analysis.Intent
		}
		// Later analyzers receive earlier safe findings for correlation, not a
		// second copy of the original content to detect independently.
		flow.EvidenceFindings = append(flow.EvidenceFindings, analysis.Findings...)
		for _, finding := range analysis.Findings {
			if finding.Action == string(VerdictBlock) {
				decision.Verdict = VerdictBlock
			}
		}
	}
}

func (e *Engine) deliver(ctx context.Context, flow Flow, decision *Decision) {
	evidenceDecision := *decision
	evidenceDecision.RedactedText = ""
	event := Event{EventID: randomID("evt"), EndpointID: e.endpointID, OccurredAt: decision.CreatedAt, Decision: evidenceDecision, PolicyHash: e.policyHash}
	if e.includeRedactedContent {
		event.RedactedText = decision.RedactedText
	}
	for _, sink := range e.sinks {
		sinkCtx, cancel := context.WithTimeout(ctx, e.analyzerTimeout)
		err := sink.Record(sinkCtx, event)
		cancel()
		if err != nil {
			decision.DeliveryErrors = append(decision.DeliveryErrors, sink.Name()+": delivery failed")
		}
	}
}

func (e *Engine) trackSession(id, provider string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sessions) >= maxSessionCount {
		var oldest string
		var oldestTime time.Time
		for key, session := range e.sessions {
			if oldest == "" || session.lastSeen.Before(oldestTime) {
				oldest, oldestTime = key, session.lastSeen
			}
		}
		delete(e.sessions, oldest)
	}
	session := e.sessions[id]
	if session == nil {
		session = &sessionState{wsPrevious: make(map[Direction][]rune)}
		e.sessions[id] = session
	}
	session.lastSeen = e.now()
	if session.provider == "" {
		session.provider = provider
	}
}

func (e *Engine) websocketScanText(flow Flow) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	session := e.sessions[flow.SessionID]
	previous := session.wsPrevious[flow.Direction]
	combined := append(append([]rune(nil), previous...), []rune(flow.Text)...)
	if len(combined) > maxWSRunes {
		combined = combined[len(combined)-maxWSRunes:]
	}
	retained := combined
	if len(retained) > retainedWSRunes {
		retained = retained[len(retained)-retainedWSRunes:]
	}
	session.wsPrevious[flow.Direction] = append([]rune(nil), retained...)
	return string(combined)
}

func randomID(prefix string) string {
	data := make([]byte, 12)
	if _, err := rand.Read(data); err != nil {
		return prefix + "-" + hex.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	}
	return prefix + "-" + hex.EncodeToString(data)
}

// Redaction offsets stay outside the serialized audit contract.
func appendRedactions(decision *Decision, values []Redaction) {
	decision.redactions = append(decision.redactions, values...)
}

func collectRedactions(decision *Decision) []Redaction {
	values := decision.redactions
	decision.redactions = nil
	return values
}

func applyRedactions(text string, redactions []Redaction) (string, bool, error) {
	if len(redactions) == 0 {
		return text, false, nil
	}
	runes := []rune(text)
	type replacement struct {
		start, end int
		entity     string
	}
	replacements := make([]replacement, 0, len(redactions))
	for _, redaction := range redactions {
		if redaction.Start < 0 || redaction.End <= redaction.Start || redaction.End > len(runes) {
			return "", false, fmt.Errorf("invalid redaction range")
		}
		replacements = append(replacements, replacement{start: redaction.Start, end: redaction.End, entity: redaction.Entity})
	}
	for i := 0; i < len(replacements); i++ {
		for j := i + 1; j < len(replacements); j++ {
			if replacements[i].start < replacements[j].end && replacements[j].start < replacements[i].end {
				return "", false, fmt.Errorf("overlapping redaction ranges")
			}
		}
	}
	for i := 0; i < len(replacements); i++ {
		for j := i + 1; j < len(replacements); j++ {
			if replacements[j].start > replacements[i].start {
				replacements[i], replacements[j] = replacements[j], replacements[i]
			}
		}
	}
	changed := false
	for _, replacement := range replacements {
		label := replacement.entity
		if strings.TrimSpace(label) == "" {
			label = "SENSITIVE"
		}
		tail := append([]rune("["+label+"]"), runes[replacement.end:]...)
		runes = append(runes[:replacement.start], tail...)
		changed = true
	}
	return string(runes), changed, nil
}
