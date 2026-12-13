// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/google/uuid"
)

type webPolicyEvaluationRequest struct {
	Capability string      `json:"capability"`
	Flow       themis.Flow `json:"flow"`
}

type webPolicyException struct {
	request   webPolicyEvaluationRequest
	decision  themis.ChannelPolicyDecision
	expiresAt time.Time
	used      bool
}

type webPolicyHandler struct {
	engine     *themis.Engine
	owner      *localInspectionServer
	mu         sync.Mutex
	exceptions map[string]*webPolicyException
}

func newWebPolicyHandler(engine *themis.Engine, owner *localInspectionServer) *webPolicyHandler {
	return &webPolicyHandler{engine: engine, owner: owner, exceptions: make(map[string]*webPolicyException)}
}

func (h *webPolicyHandler) authorize(w http.ResponseWriter, r *http.Request) bool {
	token := apiTokenFromEnvironment()
	if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return false
	}
	if h.owner != nil && h.owner.Paused() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent paused", "code": "agent_paused"})
		return false
	}
	return true
}

func (h *webPolicyHandler) pruneLocked(now time.Time) {
	for token, exception := range h.exceptions {
		if exception.used || now.After(exception.expiresAt) {
			delete(h.exceptions, token)
		}
	}
}

func (h *webPolicyHandler) evaluate(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	defer r.Body.Close()
	var input webPolicyEvaluationRequest
	decoder := json.NewDecoder(io.LimitReader(r.Body, maxRequestBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid web policy request"})
		return
	}
	if input.Capability != "web_access" && input.Capability != "password_reuse" && input.Capability != "phishing_protection" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid web policy capability"})
		return
	}
	if input.Flow.URL == "" && input.Flow.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "destination URL or host is required"})
		return
	}
	if input.Flow.Text != "" || input.Flow.Turn != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "web policy evaluation accepts destination metadata only"})
		return
	}
	if len(input.Flow.DestinationCategories) > 16 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "too many destination categories"})
		return
	}
	for _, category := range input.Flow.DestinationCategories {
		if len(category) == 0 || len(category) > 64 || strings.ContainsAny(category, "\x00\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid destination category"})
			return
		}
	}
	input.Flow.Transport, input.Flow.Direction = themis.TransportHTTP, themis.DirectionOutbound
	decision, matched := h.engine.WebPolicyDecision(input.Flow, input.Capability)
	response := map[string]any{"action": "allow", "policy_id": "", "policy_version": h.engine.PolicyHash()}
	if matched {
		response["policy_id"] = decision.PolicyID
		response["policy_version"] = decision.PolicyVersion
		switch decision.Action {
		case "off":
			response["action"] = "allow"
		case "observe":
			response["action"] = "observe"
		case "block":
			response["action"] = "block"
		case "warn":
			response["action"] = "warn"
			response["warning_text"] = decision.WarningText
			response["policy_url"] = decision.PolicyURL
			response["override_allowed"] = decision.OverrideAllowed
			response["override_reason_required"] = decision.OverrideReasonRequired
			if decision.OverrideAllowed {
				tokenBytes := make([]byte, 32)
				if _, err := rand.Read(tokenBytes); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "unable to create exception"})
					return
				}
				token := base64.RawURLEncoding.EncodeToString(tokenBytes)
				expires := time.Now().UTC().Add(5 * time.Minute)
				h.mu.Lock()
				h.pruneLocked(time.Now().UTC())
				if len(h.exceptions) >= 256 {
					h.mu.Unlock()
					writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "too many pending exceptions"})
					return
				}
				h.exceptions[token] = &webPolicyException{request: input, decision: decision, expiresAt: expires}
				h.mu.Unlock()
				response["override_token"] = token
				response["expires_at"] = expires
			}
		}
	}
	writeJSON(w, http.StatusOK, response)
}

func (h *webPolicyHandler) override(w http.ResponseWriter, r *http.Request) {
	if !h.authorize(w, r) {
		return
	}
	defer r.Body.Close()
	var input struct {
		Token         string `json:"override_token"`
		Justification string `json:"justification"`
	}
	decoder := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || len(input.Token) > 128 || len(input.Justification) > 1000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid override request"})
		return
	}
	now := time.Now().UTC()
	h.mu.Lock()
	h.pruneLocked(now)
	exception := h.exceptions[input.Token]
	if exception == nil {
		h.mu.Unlock()
		writeJSON(w, http.StatusGone, map[string]string{"error": "override is expired or unavailable"})
		return
	}
	if exception.decision.OverrideReasonRequired && strings.TrimSpace(input.Justification) == "" {
		h.mu.Unlock()
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "justification is required"})
		return
	}
	if exception.decision.PolicyVersion != h.engine.PolicyHash() {
		h.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "policy changed; request a new decision"})
		return
	}
	exception.used = true
	h.mu.Unlock()

	justification := strings.TrimSpace(input.Justification)
	override := &themis.PolicyOverride{
		PolicyID: exception.decision.PolicyID, PolicyVersion: exception.decision.PolicyVersion,
		Actor: endpointUser(), ReasonCode: "user_override", DecidedAt: now,
	}
	if justification != "" {
		digest := sha256.Sum256([]byte(justification))
		override.JustificationSHA256 = hex.EncodeToString(digest[:])
		override.JustificationLength = len(justification)
	}
	flow := exception.request.Flow
	if flow.ID == "" {
		flow.ID = uuid.NewString()
	}
	if flow.SessionID == "" {
		flow.SessionID = uuid.NewString()
	}
	decision := themis.Decision{
		ID: flow.ID, SessionID: flow.SessionID, Verdict: themis.VerdictAllow,
		Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, Host: flow.Host,
		Attribution:    themis.Attribution{Provider: "Browser Security", Channel: exception.request.Capability, Evidence: "local_controlled_exception", Confidence: 1, IdentitySource: "local_api"},
		Findings:       []themis.Finding{{Source: "themis", Kind: exception.request.Capability, RuleID: exception.decision.PolicyID, Severity: "medium", Action: "override", Description: "Controlled exception authorized; justification content withheld", Confidence: 1, PolicyVersion: exception.decision.PolicyVersion}},
		Coverage:       themis.Coverage{Mediated: false, ContentInspected: true, Note: "Destination metadata decision; no password or page content accepted"},
		PolicyOverride: override, CreatedAt: now,
	}
	tokenDigest := sha256.Sum256([]byte(input.Token))
	event := themis.Event{EventID: "web-override:" + hex.EncodeToString(tokenDigest[:8]), OccurredAt: now, Decision: decision, PolicyHash: exception.decision.PolicyVersion}
	if err := h.engine.ExportMediated(r.Context(), event); err != nil {
		h.mu.Lock()
		exception.used = false
		h.mu.Unlock()
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "override evidence could not be exported"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"action": "allow", "reason_code": "override_accepted", "policy_id": exception.decision.PolicyID, "policy_version": exception.decision.PolicyVersion})
}

func webPolicyRoutes(mux *http.ServeMux, handler *webPolicyHandler) {
	mux.HandleFunc("POST /v1/web-policy/evaluate", handler.evaluate)
	mux.HandleFunc("POST /v1/web-policy/override", handler.override)
}
