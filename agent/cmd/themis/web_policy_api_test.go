// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func webPolicyTestHandler(t *testing.T, policies []themis.ChannelPolicy, sink *recordingBrowserSink) *webPolicyHandler {
	t.Helper()
	t.Setenv("THEMIS_API_TOKEN", "web-policy-test-token")
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	if err := engine.SetChannelPolicies(policies, "web-v1"); err != nil {
		t.Fatal(err)
	}
	engine.SetPolicyHash("web-v1")
	return newWebPolicyHandler(engine, nil)
}

func webPolicyRequest(t *testing.T, handler func(http.ResponseWriter, *http.Request), value any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/web-policy", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer web-policy-test-token")
	response := httptest.NewRecorder()
	handler(response, request)
	return response
}

func webPolicyResponse(t *testing.T, response *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var value map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestControlledWebAccessExceptionExportsOnlyJustificationDigest(t *testing.T) {
	sink := &recordingBrowserSink{}
	policy := themis.ChannelPolicy{
		ID: "file-sharing-ask", Channel: "web_access", Enabled: true, Action: "warn", Destinations: []string{"*.file-sharing.example"},
		WarningText: "Temporary access requires justification", OverrideAllowed: true, OverrideReasonRequired: true, MinimumAgentVersion: "0.1.22",
	}
	handler := webPolicyTestHandler(t, []themis.ChannelPolicy{policy}, sink)
	evaluation := webPolicyResponse(t, webPolicyRequest(t, handler.evaluate, webPolicyEvaluationRequest{Capability: "web_access", Flow: themis.Flow{URL: "https://personal.file-sharing.example/upload"}}))
	if evaluation["action"] != "warn" || evaluation["override_token"] == "" {
		t.Fatalf("evaluation=%+v", evaluation)
	}
	token := evaluation["override_token"].(string)
	justification := "Approved customer migration ticket 12345"
	empty := webPolicyRequest(t, handler.override, map[string]string{"override_token": token})
	if empty.Code != http.StatusBadRequest {
		t.Fatalf("empty justification status=%d", empty.Code)
	}
	accepted := webPolicyRequest(t, handler.override, map[string]string{"override_token": token, "justification": justification})
	result := webPolicyResponse(t, accepted)
	if result["action"] != "allow" || len(sink.events) != 1 {
		t.Fatalf("override result=%+v events=%d", result, len(sink.events))
	}
	evidence, _ := json.Marshal(sink.events[0])
	if strings.Contains(string(evidence), justification) || sink.events[0].Decision.PolicyOverride == nil || sink.events[0].Decision.PolicyOverride.JustificationSHA256 == "" {
		t.Fatalf("unsafe override evidence=%s", evidence)
	}
	replayed := webPolicyRequest(t, handler.override, map[string]string{"override_token": token, "justification": justification})
	if replayed.Code != http.StatusGone {
		t.Fatalf("replayed override status=%d", replayed.Code)
	}
}

func TestRiskCategoryAndPhishingPolicyDecisions(t *testing.T) {
	access := themis.ChannelPolicy{ID: "gambling-block", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"gambling"}, MinimumAgentVersion: "0.1.22"}
	phishing := themis.ChannelPolicy{ID: "phishing-block", Channel: "phishing_protection", Enabled: true, Action: "block", RiskCategories: []string{"phishing"}, MinimumAgentVersion: "0.1.22"}
	handler := webPolicyTestHandler(t, []themis.ChannelPolicy{access, phishing}, &recordingBrowserSink{})
	blocked := webPolicyResponse(t, webPolicyRequest(t, handler.evaluate, webPolicyEvaluationRequest{Capability: "web_access", Flow: themis.Flow{Host: "betting.example", DestinationCategories: []string{"gambling"}}}))
	if blocked["action"] != "block" || blocked["policy_id"] != "gambling-block" {
		t.Fatalf("category decision=%+v", blocked)
	}
	unknown := webPolicyResponse(t, webPolicyRequest(t, handler.evaluate, webPolicyEvaluationRequest{Capability: "phishing_protection", Flow: themis.Flow{Host: "unknown.example"}}))
	if unknown["action"] != "allow" {
		t.Fatalf("phishing policy fired without verdict evidence: %+v", unknown)
	}
	verified := webPolicyResponse(t, webPolicyRequest(t, handler.evaluate, webPolicyEvaluationRequest{Capability: "phishing_protection", Flow: themis.Flow{Host: "phishing.example", DestinationCategories: []string{"phishing"}}}))
	if verified["action"] != "block" || verified["policy_id"] != "phishing-block" {
		t.Fatalf("phishing decision=%+v", verified)
	}
}

func TestPasswordReuseUsesMetadataAndApprovedOffOverride(t *testing.T) {
	broad := themis.ChannelPolicy{ID: "password-reuse-ask", Channel: "password_reuse", Enabled: true, Action: "warn", WarningText: "Corporate password reuse", OverrideAllowed: true, MinimumAgentVersion: "0.1.22"}
	approved := broad
	approved.ID, approved.Action, approved.Destinations = "approved-password-site", "off", []string{"login.example.com"}
	handler := webPolicyTestHandler(t, []themis.ChannelPolicy{broad, approved}, &recordingBrowserSink{})
	unapproved := webPolicyResponse(t, webPolicyRequest(t, handler.evaluate, webPolicyEvaluationRequest{Capability: "password_reuse", Flow: themis.Flow{URL: "https://personal.example.net/login", PasswordReuseVerified: true}}))
	if unapproved["action"] != "warn" {
		t.Fatalf("password reuse decision=%+v", unapproved)
	}
	allowed := webPolicyResponse(t, webPolicyRequest(t, handler.evaluate, webPolicyEvaluationRequest{Capability: "password_reuse", Flow: themis.Flow{URL: "https://login.example.com/login", PasswordReuseVerified: true}}))
	if allowed["action"] != "allow" || allowed["policy_id"] != approved.ID {
		t.Fatalf("approved password destination=%+v", allowed)
	}
	rejected := webPolicyRequest(t, handler.evaluate, webPolicyEvaluationRequest{Capability: "password_reuse", Flow: themis.Flow{URL: "https://personal.example.net/login", Text: "must-not-be-accepted", PasswordReuseVerified: true}})
	if rejected.Code != http.StatusBadRequest {
		t.Fatalf("password content was accepted: %d", rejected.Code)
	}
}
