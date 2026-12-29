// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/themis"
)

func navigationFingerprint(host string) string {
	digest := sha256.Sum256([]byte(host))
	return hex.EncodeToString(digest[:])
}

func (h *browserObservationHandler) navigationResponse(ctx context.Context, message browserproto.Message) browserproto.Response {
	response := browserproto.Response{SchemaVersion: 1, AttemptID: message.AttemptID, ArtifactID: message.ArtifactID, Status: browserproto.StatusObserved, ReasonCode: "ok"}
	if err := browserproto.ValidateMessage(message); err != nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		return response
	}
	if h.engine == nil {
		response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		return response
	}
	parsed, err := url.Parse(message.URL)
	if err != nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		return response
	}
	host := parsed.Hostname()
	snapshot := h.engine.BrowserScanSnapshot()
	now := time.Now().UTC()
	if message.Capability == "web_access_audit" {
		passiveFlow := themis.Flow{ID: message.AttemptID, Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, URL: message.URL, Host: host}
		match, matched, verdict, capability, verdictErr := evaluateBrowserNavigation(ctx, h.engine, passiveFlow)
		message.Capability = capability
		if verdict != nil {
			response.URLVerdict = &browserproto.URLVerdictMetadata{Status: "verified", Provider: verdict.Provider, ProviderVersion: verdict.ProviderVersion, Categories: append([]string(nil), verdict.Categories...), Confidence: verdict.Confidence, ExpiresAt: verdict.ExpiresAt, ObservedAt: verdict.ObservedAt, Stale: verdict.Stale, FailureMode: snapshot.BrowserPolicy.FailureMode}
		}
		if verdictErr != nil {
			response.ReasonCode = "reputation_unavailable"
			response.URLVerdict = &browserproto.URLVerdictMetadata{Status: "unknown", FailureMode: snapshot.BrowserPolicy.FailureMode}
		}
		if !matched || match.Action != "observe" {
			response.Decision = &browserproto.BrowserDecision{Action: "allow", PolicyHash: snapshot.PolicyHash, ReasonCode: "passive_observation_not_applicable", ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host)}
			return response
		}
		reason := "signed_policy"
		if match.ReasonCode != "" {
			reason = match.ReasonCode
		}
		response.Decision = &browserproto.BrowserDecision{Action: "observe", PolicyHash: snapshot.PolicyHash, PolicyAction: match.Action, ReasonCode: reason, ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host), PolicyID: match.PolicyID}
		var categories []string
		if verdict != nil && verdictErr == nil {
			categories = append([]string(nil), verdict.Categories...)
		}
		h.exportNavigationEvent(ctx, message, host, match.PolicyVersion, "observe", message.Capability, match.PolicyID, "Signed passive browser navigation audit matched", now, match.LoggingEnabled, categories)
		return response
	}
	if message.Capability == "navigation" || message.Capability == "web_access" || message.Capability == "phishing_protection" {
		if !h.engine.NavigationGateEnabled() {
			response.Decision = &browserproto.BrowserDecision{Action: "allow", PolicyHash: snapshot.PolicyHash, ReasonCode: "navigation_enforcement_disabled", ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host)}
			return response
		}
	}
	if message.Capability == "file_download" && !h.engine.DownloadPolicyEnabled() {
		response.Decision = &browserproto.BrowserDecision{Action: "allow", PolicyHash: snapshot.PolicyHash, ReasonCode: "download_enforcement_disabled", ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host)}
		return response
	}
	if message.Capability == "search_reputation" {
		verdict, lookupErr := h.engine.LookupURLVerdict(ctx, message.URL)
		response.Decision = &browserproto.BrowserDecision{Action: "allow", PolicyHash: snapshot.PolicyHash, ReasonCode: "reputation_lookup", ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host)}
		if lookupErr != nil {
			response.Status, response.ReasonCode = browserproto.StatusUnavailable, "reputation_unavailable"
			response.URLVerdict = &browserproto.URLVerdictMetadata{Status: "unknown", FailureMode: snapshot.BrowserPolicy.FailureMode}
			return response
		}
		response.URLVerdict = &browserproto.URLVerdictMetadata{Status: "verified", Provider: verdict.Provider, ProviderVersion: verdict.ProviderVersion, Categories: append([]string(nil), verdict.Categories...), Confidence: verdict.Confidence, ExpiresAt: verdict.ExpiresAt, ObservedAt: verdict.ObservedAt, Stale: verdict.Stale, FailureMode: snapshot.BrowserPolicy.FailureMode}
		return response
	}
	flow := themis.Flow{ID: message.AttemptID, Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound, URL: message.URL, Host: host, PasswordReuseVerified: message.ReuseVerified}
	var match themis.ChannelPolicyDecision
	var matched bool
	var verdict *themis.URLVerdict
	var verdictErr error
	if message.Capability == "file_download" {
		match, matched = h.engine.ChannelPolicyDecision(themis.ChannelPolicyContext{
			Channel: "browser_download", Action: "download", Host: host, URL: message.URL, EndpointUser: snapshot.EndpointUser,
			FileExtension: message.FileExtension, FileSize: int64(message.DeclaredSize), InspectionIncomplete: false,
		})
	} else if message.Capability == "navigation" {
		match, matched, verdict, message.Capability, verdictErr = evaluateBrowserNavigation(ctx, h.engine, flow)
	} else {
		match, matched, verdict, verdictErr = h.engine.EvaluateWebPolicy(ctx, flow, message.Capability)
	}
	if verdict != nil {
		response.URLVerdict = &browserproto.URLVerdictMetadata{Status: "verified", Provider: verdict.Provider, ProviderVersion: verdict.ProviderVersion, Categories: append([]string(nil), verdict.Categories...), Confidence: verdict.Confidence, ExpiresAt: verdict.ExpiresAt, ObservedAt: verdict.ObservedAt, Stale: verdict.Stale, FailureMode: snapshot.BrowserPolicy.FailureMode}
	}
	if verdictErr != nil {
		response.ReasonCode = "reputation_unavailable"
		response.URLVerdict = &browserproto.URLVerdictMetadata{Status: "unknown", FailureMode: snapshot.BrowserPolicy.FailureMode}
	}
	var destinationCategories []string
	if verdict != nil && verdictErr == nil {
		destinationCategories = append([]string(nil), verdict.Categories...)
	}
	if !matched && verdictErr != nil {
		action := "allow"
		if snapshot.BrowserPolicy.FailureMode == "fail_closed" {
			action = "block"
		}
		response.Decision = &browserproto.BrowserDecision{Action: action, PolicyHash: snapshot.PolicyHash, ReasonCode: "reputation_unavailable", FailClosed: snapshot.BrowserPolicy.FailureMode == "fail_closed", ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host)}
		h.exportNavigationEvent(ctx, message, host, snapshot.PolicyHash, "allow", "web_policy_provider", "reputation_unavailable", "URL verdict unavailable; signed failure mode applied", now, true, nil)
		return response
	}
	if !matched {
		response.Decision = &browserproto.BrowserDecision{Action: "allow", PolicyHash: snapshot.PolicyHash, ReasonCode: "no_matching_policy", FailClosed: snapshot.BrowserPolicy.FailureMode == "fail_closed", ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host)}
		return response
	}
	action := match.Action
	reason := "signed_policy"
	switch action {
	case "off":
		action, reason = "allow", "explicit_allow"
	case "observe":
		action = "observe"
	case "warn":
		action = "warn"
	case "block", "prevent":
		action = "block"
	}
	if match.ReasonCode != "" {
		reason = match.ReasonCode
	}
	response.Decision = &browserproto.BrowserDecision{
		Action: action, PolicyHash: snapshot.PolicyHash, PolicyAction: match.Action, ReasonCode: reason,
		AllowContinue: match.OverrideAllowed, FailClosed: snapshot.BrowserPolicy.FailureMode == "fail_closed",
		ExpiresAt: now.Add(30 * time.Second), ContentFingerprint: navigationFingerprint(host), PolicyID: match.PolicyID,
		WarningText: match.WarningText, PolicyURL: match.PolicyURL, OverrideAllowed: match.OverrideAllowed, OverrideReasonRequired: match.OverrideReasonRequired,
	}
	if match.Action == "warn" {
		h.warnings.put(browserWarning{
			attemptID: message.AttemptID, artifactID: message.ArtifactID, provider: message.Provider, action: message.Action,
			artifactKind: message.ArtifactKind, mediaType: message.MediaType, declaredSize: message.DeclaredSize, fingerprint: response.Decision.ContentFingerprint,
			decision: *response.Decision, policyVersion: match.PolicyVersion, endpointUser: snapshot.EndpointUser, host: host,
			channel: message.Capability, suppressLogging: !match.LoggingEnabled, expires: response.Decision.ExpiresAt,
		})
	}
	findingAction := match.Action
	if findingAction == "off" {
		findingAction = "allow"
	}
	// Passive web_access_audit owns observe-only evidence. The active gate
	// records Block, Ask, and explicit Allow decisions without duplicating Audit.
	if match.Action != "observe" {
		h.exportNavigationEvent(ctx, message, host, match.PolicyVersion, findingAction, message.Capability, match.PolicyID, "Signed browser navigation policy matched", now, match.LoggingEnabled, destinationCategories)
	}
	return response
}

func navigationActionRank(action string) int {
	switch action {
	case "block", "prevent":
		return 4
	case "warn":
		return 3
	case "observe":
		return 2
	case "off":
		return 1
	default:
		return 0
	}
}

func evaluateBrowserNavigation(ctx context.Context, engine *themis.Engine, flow themis.Flow) (themis.ChannelPolicyDecision, bool, *themis.URLVerdict, string, error) {
	access, accessMatched, accessVerdict, accessErr := engine.EvaluateWebPolicy(ctx, flow, "web_access")
	phishing, phishingMatched, phishingVerdict, phishingErr := engine.EvaluateWebPolicy(ctx, flow, "phishing_protection")
	selected := access
	matched := accessMatched
	capability := "web_access"
	if phishingMatched && (!accessMatched || navigationActionRank(phishing.Action) > navigationActionRank(access.Action)) {
		selected, matched, capability = phishing, true, "phishing_protection"
	}
	verdict := accessVerdict
	if verdict == nil {
		verdict = phishingVerdict
	}
	return selected, matched, verdict, capability, errors.Join(accessErr, phishingErr)
}

func (h *browserObservationHandler) exportNavigationEvent(ctx context.Context, message browserproto.Message, host, policyVersion, action, kind, ruleID, description string, now time.Time, logging bool, destinationCategories []string) {
	if !logging {
		return
	}
	verdict := themis.VerdictAllow
	if action == "block" || action == "prevent" {
		verdict = themis.VerdictBlock
	}
	eventAction := "connect"
	direction := themis.DirectionOutbound
	coverageNote := "Pre-delivery destination metadata policy; page content not inspected"
	if message.Capability == "password_reuse" {
		eventAction = "submit"
		coverageNote = "Local salted-verifier password reuse signal; password and verifier not exported"
	}
	if message.Capability == "file_download" {
		eventAction = "download"
		direction = themis.DirectionInbound
		coverageNote = "Browser download paused for destination and file metadata policy; file content not inspected by this path"
	}
	decision := themis.Decision{
		ID: "browser-navigation:" + message.AttemptID, Verdict: verdict, Transport: themis.TransportHTTP, Direction: direction, Host: host,
		DestinationCategories: append([]string(nil), destinationCategories...),
		Attribution:           themis.Attribution{Provider: "Browser Security", Channel: message.Capability, Evidence: "native_navigation_policy", Confidence: 1, IdentitySource: "verified-local-extension"},
		Sensor:                &themis.SensorEvidence{Name: "themis-browser-sensor", Version: message.ExtensionVersion, RecordType: "browser_navigation", EventType: message.Capability + "." + eventAction, BrowserFamily: message.BrowserFamily, BrowserVersion: message.BrowserVersion},
		Findings:              []themis.Finding{{Source: "themis", Kind: kind, RuleID: ruleID, Severity: "medium", Action: action, Description: description, Confidence: 1, ConfidenceBasis: "signed_channel_policy", PolicyVersion: policyVersion}},
		Coverage:              themis.Coverage{Mediated: false, ContentInspected: false, Note: coverageNote}, CreatedAt: now,
	}
	event := themis.Event{EventID: "browser-navigation:" + message.AttemptID, OccurredAt: now, Decision: decision, PolicyHash: policyVersion}
	if err := h.engine.ExportMediated(ctx, event); err != nil && agentLog != nil {
		agentLog.Error("navigation_evidence_failed", "Navigation evidence delivery failed", map[string]any{"component": "browser_navigation", "policy_id": ruleID})
	}
}
