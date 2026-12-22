// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

// SecureBrowsingSettings is the endpoint-local projection of signed browsing
// rules. Optional fields are resolved independently in priority order so older
// rules can coexist with newer global controls.
type SecureBrowsingSettings struct {
	PasswordReuseAction   string   `json:"password_reuse_action"`
	ProtectedDestinations []string `json:"protected_destinations,omitempty"`
	Exclusions            []string `json:"exclusions,omitempty"`
	SafeSearch            bool     `json:"safe_search"`
	SearchReputation      bool     `json:"search_reputation"`
	IncognitoMode         string   `json:"incognito_mode"`
}

func securePolicySourceMatches(policy ChannelPolicy, endpointUser string) bool {
	if !policyScopeMatches(policy.EndpointUsers, endpointUser) {
		return false
	}
	// Group expansion adds explicit endpoint users. A group-only policy with no
	// locally known group membership must not become an organization-wide rule.
	if len(policy.EndpointGroups) > 0 && len(policy.EndpointUsers) == 0 {
		return false
	}
	return true
}

func (e *Engine) SecureBrowsingSettings() SecureBrowsingSettings {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	settings := SecureBrowsingSettings{PasswordReuseAction: "off", IncognitoMode: "none"}
	passwordResolved, safeSearchResolved, reputationResolved, incognitoResolved := false, false, false, false
	for _, policy := range e.channelPolicies {
		if !policy.Enabled || policy.Channel != "password_reuse" && policy.Channel != "phishing_protection" || !securePolicySourceMatches(policy, e.endpointUser) {
			continue
		}
		if !passwordResolved && policy.Channel == "password_reuse" {
			settings.PasswordReuseAction = policy.Action
			settings.ProtectedDestinations = append([]string(nil), policy.ProtectedDestinations...)
			settings.Exclusions = append([]string(nil), policy.Exclusions...)
			passwordResolved = true
		}
		if !safeSearchResolved && policy.SafeSearch != nil {
			settings.SafeSearch = *policy.SafeSearch
			safeSearchResolved = true
		}
		if !reputationResolved && policy.SearchReputation != nil {
			settings.SearchReputation = *policy.SearchReputation
			reputationResolved = true
		}
		if !incognitoResolved && policy.IncognitoMode != "" && policy.IncognitoMode != "none" {
			settings.IncognitoMode = policy.IncognitoMode
			incognitoResolved = true
		}
	}
	return settings
}
