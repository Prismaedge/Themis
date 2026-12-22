package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/themis"
)

type browserObservationHandler struct {
	engine        *themis.Engine
	owner         *localInspectionServer
	attempts      *browserAttemptStore
	warnings      *browserWarningStore
	complete      func(context.Context, *themis.Engine, CompletedAttempt) browserproto.Response
	semanticOnce  sync.Once
	semanticSpool *semanticSpool
	semanticErr   error
}

func newBrowserObservationHandler(engine *themis.Engine, owner *localInspectionServer) http.Handler {
	handler := &browserObservationHandler{engine: engine, owner: owner, attempts: newBrowserAttemptStore(), warnings: newBrowserWarningStore()}
	handler.complete = func(ctx context.Context, engine *themis.Engine, attempt CompletedAttempt) browserproto.Response {
		return completeBrowserObservationWithWarnings(ctx, engine, attempt, handler.warnings)
	}
	return handler
}

func (h *browserObservationHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := apiTokenFromEnvironment()
	if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if h.owner != nil && h.owner.Paused() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent paused", "code": "agent_paused"})
		return
	}
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var message browserproto.Message
	if err := decoder.Decode(&message); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid browser observation JSON"})
		return
	}
	if err := ensureJSONEOF(decoder); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multiple JSON values are not accepted"})
		return
	}
	if message.Type != "abort" && h.extensionDisabled(message) {
		response := browserproto.Response{SchemaVersion: 1, AttemptID: message.AttemptID, ArtifactID: message.ArtifactID, Status: browserproto.StatusObserved, ReasonCode: "inspection_disabled"}
		if err := browserproto.ValidateMessage(message); err != nil {
			response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		}
		h.decorate(&response, message)
		writeJSON(w, http.StatusOK, response)
		return
	}
	if message.Type == "web_policy" {
		response := h.navigationResponse(r.Context(), message)
		h.decorate(&response, message)
		writeJSON(w, http.StatusOK, response)
		return
	}
	if message.Type == "config" {
		response := browserproto.Response{SchemaVersion: 1, AttemptID: message.AttemptID, ArtifactID: message.ArtifactID, Status: browserproto.StatusObserved, ReasonCode: "ok"}
		if err := browserproto.ValidateMessage(message); err != nil {
			response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		}
		h.decorate(&response, message)
		writeJSON(w, http.StatusOK, response)
		return
	}
	if message.Type == "override" {
		response := h.resolveOverride(r.Context(), message)
		h.decorate(&response, message)
		writeJSON(w, http.StatusOK, response)
		return
	}
	if message.Type == "semantic_turn" {
		response := h.semanticTurnResponse(message)
		h.decorate(&response, message)
		writeJSON(w, http.StatusOK, response)
		return
	}
	response := h.attempts.Apply(r.Context(), message)
	if message.Type != "complete" || response.Status != browserproto.StatusObserved {
		h.decorate(&response, message)
		writeJSON(w, http.StatusOK, response)
		return
	}
	completed, ok := h.attempts.TakeCompleted(message.AttemptID)
	if !ok {
		h.decorate(&response, message)
		writeJSON(w, http.StatusOK, response)
		return
	}
	if h.engine == nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		writeJSON(w, http.StatusOK, response)
		return
	}
	response = h.complete(r.Context(), h.engine, completed)
	h.decorate(&response, message)
	writeJSON(w, http.StatusOK, response)
}

func (h *browserObservationHandler) extensionDisabled(message browserproto.Message) bool {
	if h.engine == nil || message.ExtensionID == "" {
		return false
	}
	snapshot := h.engine.BrowserScanSnapshot()
	decision, matched := h.engine.ChannelPolicyDecision(themis.ChannelPolicyContext{
		Channel: "browser_extension", Action: "connect", Provider: message.Provider, EndpointUser: snapshot.EndpointUser,
		ExtensionID: message.ExtensionID, Store: "local", Permissions: []string{"nativeMessaging", "storage"},
	})
	return matched && decision.Action == "block"
}

// decorate attaches the current prompt gate projection so the extension only
// holds submissions while a signed prompt warn/block policy is active.
func (h *browserObservationHandler) decorate(response *browserproto.Response, message browserproto.Message) {
	if h.engine == nil {
		return
	}
	snapshot := h.engine.BrowserScanSnapshot()
	disabled := h.extensionDisabled(message)
	response.PromptGate = &browserproto.PromptGate{
		Hold: !disabled && h.engine.PromptGateHold(), FailClosed: !disabled && snapshot.BrowserPolicy.FailureMode == "fail_closed", Disabled: disabled,
	}
	response.NavigationGate = &browserproto.NavigationGate{Enabled: !disabled && h.engine.NavigationGateEnabled(), DownloadEnabled: !disabled && h.engine.DownloadPolicyEnabled(), FailureMode: snapshot.BrowserPolicy.FailureMode}
	secureBrowsing := h.engine.SecureBrowsingSettings()
	if disabled {
		secureBrowsing = themis.SecureBrowsingSettings{PasswordReuseAction: "off", IncognitoMode: "none"}
	}
	response.SecureBrowsing = &secureBrowsing
	if snapshot.SemanticPolicy.Configured {
		response.PromptGate.SemanticAnalysis = &browserproto.SemanticAnalysisGate{
			Enabled:     !disabled && h.engine.SemanticAnalysisEnabled(snapshot.EndpointID),
			ContentMode: snapshot.SemanticPolicy.ContentMode, MaxTextBytes: snapshot.SemanticPolicy.MaxTextBytes,
		}
	}
}

func (h *browserObservationHandler) getSemanticSpool() (*semanticSpool, error) {
	if h.engine == nil || h.owner == nil || h.owner.managementURL == "" {
		return nil, fmt.Errorf("semantic SIC transport is unavailable")
	}
	h.semanticOnce.Do(func() {
		snapshot := h.engine.BrowserScanSnapshot()
		spool, err := newSemanticSpool(snapshot.EndpointID, snapshot.EndpointUser, h.owner.managementURL)
		if err == nil {
			spool.enabled = func() bool { return h.engine.SemanticAnalysisEnabled(snapshot.EndpointID) }
			spool.Start(context.Background())
		}
		h.semanticSpool, h.semanticErr = spool, err
	})
	return h.semanticSpool, h.semanticErr
}

func semanticOptionalRedaction(text string) (string, []string, error) {
	if text == "" {
		return "", nil, nil
	}
	return themis.RedactSemanticText(text)
}

func semanticRequestFromTurn(message browserproto.Message, snapshot themis.BrowserScanSnapshot) (themis.SemanticAnalysisRequest, error) {
	turn := message.SemanticTurn
	if turn == nil {
		return themis.SemanticAnalysisRequest{}, fmt.Errorf("semantic turn is required")
	}
	outbound, outboundCategories, err := semanticOptionalRedaction(turn.Content.OutboundText)
	if err != nil {
		return themis.SemanticAnalysisRequest{}, err
	}
	inbound, inboundCategories, err := semanticOptionalRedaction(turn.Content.InboundText)
	if err != nil {
		return themis.SemanticAnalysisRequest{}, err
	}
	text := outbound
	if inbound != "" {
		if text != "" {
			text += "\n"
		}
		text += inbound
	}
	if text == "" || len(text) > snapshot.SemanticPolicy.MaxTextBytes {
		return themis.SemanticAnalysisRequest{}, fmt.Errorf("semantic text exceeds the signed limit")
	}
	categorySet := make(map[string]bool)
	for _, category := range append(outboundCategories, inboundCategories...) {
		categorySet[category] = true
	}
	categories := make([]string, 0, len(categorySet))
	for category := range categorySet {
		categories = append(categories, category)
	}
	sort.Strings(categories)
	status := "not_applied"
	if len(categories) > 0 {
		status = "pipelock"
	}
	findings := make([]themis.Finding, 0, len(categories))
	for _, category := range categories {
		findings = append(findings, themis.Finding{
			Source: "pipelock", Kind: "secret_or_dlp", RuleID: category, Severity: "high", Action: "observe",
			Description: "Sensitive data detected; matched content withheld", Confidence: 1, DataCategories: []string{category},
		})
	}
	now := time.Now().UTC()
	_, host := browserProviderAndHost(message.Provider)
	digest := sha256.Sum256([]byte(text))
	policyDigest := sha256.Sum256([]byte(snapshot.PolicyHash))
	retention := turn.Content.RetentionSeconds
	if snapshot.SemanticPolicy.RetentionSeconds < retention {
		retention = snapshot.SemanticPolicy.RetentionSeconds
	}
	return themis.SemanticAnalysisRequest{
		SchemaVersion: semanticRequestVersion, AnalysisID: message.AttemptID,
		EndpointID: snapshot.EndpointID, EndpointUser: snapshot.EndpointUser, OccurredAt: now, Provider: message.Provider,
		Sensor: themis.SemanticSensor{
			ExtensionID: message.ExtensionID, ExtensionVersion: message.ExtensionVersion, AgentVersion: agentVersion,
			Health: "available", PolicyStatus: snapshot.PolicySyncStatus, LastObservationAt: now,
		},
		PolicyHash: hex.EncodeToString(policyDigest[:]), Conversation: turn.Conversation,
		Context: themis.SemanticContext{Host: host, Action: "conversation_turn", Direction: "bidirectional", LocalFindings: findings},
		Content: themis.SemanticContent{
			Mode: "redacted", Text: text, OutboundText: outbound, InboundText: inbound, Language: turn.Content.Language,
			TextSHA256: hex.EncodeToString(digest[:]), RawContentApproved: false, RetentionSeconds: retention,
			Redaction: themis.SemanticRedaction{Status: status, ScanCompleted: true, Categories: categories}, Attachments: []themis.SemanticAttachment{},
		},
		Analysis: themis.SemanticAnalysisOptions{Engines: append([]string(nil), snapshot.SemanticPolicy.Engines...), EvaluationMode: "shadow", RequestedAt: now, TimeoutSeconds: 30},
	}, nil
}

func (h *browserObservationHandler) semanticTurnResponse(message browserproto.Message) browserproto.Response {
	response := browserproto.Response{SchemaVersion: 1, AttemptID: message.AttemptID, ArtifactID: message.ArtifactID, Status: browserproto.StatusObserved, ReasonCode: "semantic_queued", AnalysisID: message.AttemptID}
	if err := browserproto.ValidateMessage(message); err != nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		return response
	}
	if h.engine == nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		return response
	}
	snapshot := h.engine.BrowserScanSnapshot()
	if !h.engine.SemanticAnalysisEnabled(snapshot.EndpointID) {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "semantic_disabled"
		return response
	}
	request, err := semanticRequestFromTurn(message, snapshot)
	if err != nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "semantic_redaction_failed"
		return response
	}
	spool, err := h.getSemanticSpool()
	if err != nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "semantic_unavailable"
		return response
	}
	if err := spool.Submit(request); err != nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "semantic_rejected"
		return response
	}
	return response
}

// resolveOverride continues a held upload after a signed warn policy when the
// user chose to proceed. Raw justification text is never stored or exported;
// only its digest and length become evidence.
func (h *browserObservationHandler) resolveOverride(ctx context.Context, message browserproto.Message) browserproto.Response {
	response := browserproto.Response{SchemaVersion: 1, AttemptID: message.AttemptID, ArtifactID: message.ArtifactID, Status: browserproto.StatusObserved, ReasonCode: "ok"}
	if err := browserproto.ValidateMessage(message); err != nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		return response
	}
	warning, ok := h.warnings.take(message.AttemptID, time.Now().UTC())
	if !ok || warning.artifactID != message.ArtifactID {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "override_unavailable"
		return response
	}
	if !warning.decision.OverrideAllowed {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "override_not_allowed"
		return response
	}
	justification := strings.TrimSpace(message.Justification)
	if warning.decision.OverrideReasonRequired && justification == "" {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "justification_required"
		return response
	}
	now := time.Now().UTC()
	provider, host := browserProviderAndHost(warning.provider)
	channel := "browser_extension"
	if warning.host != "" {
		provider, host = "Browser Security", warning.host
	}
	if warning.channel != "" {
		channel = warning.channel
	}
	override := &themis.PolicyOverride{
		PolicyID: warning.decision.PolicyID, PolicyVersion: warning.policyVersion,
		Actor: warning.endpointUser, ReasonCode: "user_override", DecidedAt: now,
	}
	if justification != "" {
		sum := sha256.Sum256([]byte(justification))
		override.JustificationSHA256 = hex.EncodeToString(sum[:])
		override.JustificationLength = len(justification)
	}
	decision := themis.Decision{
		ID: "browser-override:" + warning.artifactID, SessionID: "browser:" + warning.attemptID,
		Verdict: themis.VerdictAllow, Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, Host: host,
		Attribution:        themis.Attribution{Provider: provider, ServiceName: provider, Channel: channel, Evidence: "native_messaging_override", Confidence: 0.98, IdentitySource: "verified-local-extension"},
		ContentFingerprint: warning.fingerprint,
		Findings:           []themis.Finding{},
		Coverage:           themis.Coverage{Mediated: false, ContentInspected: true, Note: "Authorized override of a signed warn policy"},
		PolicyOverride:     override, CreatedAt: now,
	}
	event := themis.Event{EventID: "browser-override:" + warning.attemptID, OccurredAt: now, Decision: decision, PolicyHash: warning.decision.PolicyHash}
	if h.engine == nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		return response
	}
	if !warning.suppressLogging {
		if err := h.engine.ExportMediated(ctx, event); err != nil {
			response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
			return response
		}
	}
	response.Decision = &browserproto.BrowserDecision{
		Action: "allow", PolicyHash: warning.decision.PolicyHash, PolicyAction: "warn",
		ReasonCode: "override_accepted", AllowContinue: true, FailClosed: warning.decision.FailClosed,
		ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: warning.fingerprint,
		PolicyID: warning.decision.PolicyID,
	}
	return response
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON value")
	}
	return nil
}
