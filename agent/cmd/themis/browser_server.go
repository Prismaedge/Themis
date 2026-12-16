package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/themis"
)

type browserObservationHandler struct {
	engine   *themis.Engine
	owner    *localInspectionServer
	attempts *browserAttemptStore
	warnings *browserWarningStore
	complete func(context.Context, *themis.Engine, CompletedAttempt) browserproto.Response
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
		Attribution:        themis.Attribution{Provider: provider, ServiceName: provider, Channel: "browser_extension", Evidence: "native_messaging_override", Confidence: 0.98, IdentitySource: "verified-local-extension"},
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
	if err := h.engine.ExportMediated(ctx, event); err != nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		return response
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
