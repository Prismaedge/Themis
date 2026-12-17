// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"net/url"
	"path"
	"strings"
)

func flowDestination(flow Flow) (string, string) {
	host := strings.ToLower(strings.TrimSpace(flow.Host))
	if flow.URL == "" {
		return host, ""
	}
	parsed, err := url.Parse(flow.URL)
	if err != nil {
		return host, flow.URL
	}
	if host == "" {
		host = strings.ToLower(parsed.Hostname())
	}
	return host, flow.URL
}

func findingCategories(findings []Finding) []string {
	seen := make(map[string]bool)
	var categories []string
	for _, finding := range findings {
		values := append([]string{finding.Kind, finding.RuleID}, finding.DataCategories...)
		for _, value := range values {
			if value != "" && !seen[value] {
				seen[value] = true
				categories = append(categories, value)
			}
		}
	}
	return categories
}

func applySignedChannelDecision(decision *Decision, channel string, match ChannelPolicyDecision, observeOnly bool) {
	if match.Action == "off" {
		return
	}
	kind := "activity_policy"
	description := "Signed endpoint activity policy matched this action"
	if channel == "web_access" {
		kind = "web_access"
		description = "Signed web access policy matched this destination"
	}
	severity := "medium"
	if match.Action == "block" {
		severity = "high"
	}
	decision.Findings = append(decision.Findings, Finding{
		Source: "themis", Kind: kind, RuleID: match.PolicyID, Severity: severity, Action: match.Action,
		Description: description, Confidence: 1, ConfidenceBasis: "signed_channel_policy", PolicyVersion: match.PolicyVersion,
	})
	if match.Action == "block" && !observeOnly {
		decision.Verdict = VerdictBlock
	}
}

func (e *Engine) WebPolicyDecision(flow Flow, capability string) (ChannelPolicyDecision, bool) {
	host, rawURL := flowDestination(flow)
	context := ChannelPolicyContext{
		Provider: attributeFlow(flow, e.approved).Provider, Host: host, URL: rawURL, ServiceName: flow.ServiceName,
		EndpointUser: e.endpointUser, RiskCategories: append([]string(nil), flow.DestinationCategories...),
	}
	switch capability {
	case "web_access":
		context.Channel, context.Action = "web_access", "connect"
	case "password_reuse":
		// A password-field submission is itself the metadata signal. No password
		// value is accepted by this decision boundary.
		context.Channel, context.Action, context.HasFindings = "password_reuse", "submit", true
	case "phishing_protection":
		context.Channel, context.Action = "phishing_protection", "connect"
		context.HasFindings = len(flow.DestinationCategories) > 0
	default:
		return ChannelPolicyDecision{}, false
	}
	return e.ChannelPolicyDecision(context)
}

func (e *Engine) applyDestinationPolicies(flow Flow, decision *Decision) {
	if flow.Transport != TransportHTTP {
		return
	}
	host, rawURL := flowDestination(flow)
	base := ChannelPolicyContext{
		Provider: decision.Attribution.Provider, Host: host, URL: rawURL, ServiceName: flow.ServiceName,
		EndpointUser: e.endpointUser, DataCategories: findingCategories(decision.Findings), Matches: ChannelPolicyMatchesFromFindings(decision.Findings), HasFindings: len(decision.Findings) > 0,
		RiskCategories: append([]string(nil), flow.DestinationCategories...),
	}
	web := base
	web.Channel, web.Action = "web_access", "connect"
	if match, ok := e.ChannelPolicyDecision(web); ok {
		applySignedChannelDecision(decision, web.Channel, match, e.observeOnly)
	}
	if decision.Verdict == VerdictBlock || flow.Direction != DirectionInbound || flow.URL == "" {
		return
	}
	parsed, err := url.Parse(flow.URL)
	if err != nil {
		return
	}
	download := base
	download.Channel, download.Action = "browser_download", "download"
	download.FileExtension = strings.ToLower(path.Ext(parsed.Path))
	if match, ok := e.ChannelPolicyDecision(download); ok {
		applySignedChannelDecision(decision, download.Channel, match, e.observeOnly)
	}
}

func (e *Engine) applyActivityPolicy(flow Flow, decision *Decision) {
	if flow.Activity == nil {
		return
	}
	activity := flow.Activity
	host, rawURL := flowDestination(flow)
	if activity.Destination.Host != "" {
		host = activity.Destination.Host
	}
	context := ChannelPolicyContext{
		Channel: string(activity.Channel), Action: string(activity.Action), Provider: decision.Attribution.Provider,
		Host: host, URL: rawURL, ServiceName: activity.Destination.Service, EndpointUser: activity.EndpointUser,
		DataCategories: findingCategories(decision.Findings), Matches: ChannelPolicyMatchesFromFindings(decision.Findings), HasFindings: len(decision.Findings) > 0,
	}
	if activity.Artifact != nil {
		context.FileExtension = activity.Artifact.FileExtension
	}
	if match, ok := e.ChannelPolicyDecision(context); ok {
		applySignedChannelDecision(decision, context.Channel, match, e.observeOnly)
	}
}
