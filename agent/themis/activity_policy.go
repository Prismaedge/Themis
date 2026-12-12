package themis

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
)

var (
	channelPolicyIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	channelPolicyVersionPattern = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	channelPolicyWildcard       = regexp.MustCompile(`[?*\[\]{}]`)
)

type ChannelPolicy struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name,omitempty"`
	Channel                string   `json:"channel"`
	Enabled                bool     `json:"enabled"`
	Action                 string   `json:"action"`
	ActivityActions        []string `json:"activity_actions"`
	EntityCategories       []string `json:"entity_categories"`
	EndpointUsers          []string `json:"endpoint_users"`
	EndpointGroups         []string `json:"endpoint_groups"`
	Providers              []string `json:"providers"`
	Destinations           []string `json:"destinations"`
	WarningText            string   `json:"warning_text"`
	PolicyURL              string   `json:"policy_url"`
	OverrideAllowed        bool     `json:"override_allowed"`
	OverrideReasonRequired bool     `json:"override_reason_required"`
	MinimumAgentVersion    string   `json:"minimum_agent_version"`
	UpdatedAt              string   `json:"updated_at"`
}

type ChannelPolicyContext struct {
	Channel        string
	Action         string
	Provider       string
	Host           string
	ServiceName    string
	EndpointUser   string
	EndpointGroups []string
	DataCategories []string
	HasFindings    bool
}

type ChannelPolicyDecision struct {
	PolicyID               string
	PolicyVersion          string
	Action                 string
	WarningText            string
	PolicyURL              string
	OverrideAllowed        bool
	OverrideReasonRequired bool
}

func safePolicyText(value string, maximum int, label string) error {
	if len(value) > maximum || strings.ContainsAny(value, "\x00\r\n") {
		return fmt.Errorf("invalid channel policy %s", label)
	}
	return nil
}

func clonePolicyList(values []string, label string) ([]string, error) {
	if len(values) > 64 {
		return nil, fmt.Errorf("too many channel policy %s values", label)
	}
	result := append([]string(nil), values...)
	for _, value := range result {
		if err := safePolicyText(value, 128, label); err != nil {
			return nil, err
		}
	}
	return result, nil
}

func validateChannelPolicy(policy ChannelPolicy) error {
	if !channelPolicyIDPattern.MatchString(policy.ID) || !channelPolicyVersionPattern.MatchString(policy.MinimumAgentVersion) {
		return fmt.Errorf("invalid channel policy identity")
	}
	switch policy.Channel {
	case "browser_upload", "browser_prompt", "clipboard", "usb", "file_access", "desktop_app", "print", "http", "mcp", "websocket":
	default:
		return fmt.Errorf("invalid channel policy channel")
	}
	switch policy.Action {
	case "observe", "warn", "block", "off":
	default:
		return fmt.Errorf("invalid channel policy action")
	}
	if policy.Action == "warn" && strings.TrimSpace(policy.WarningText) == "" {
		return fmt.Errorf("channel policy warning text is required")
	}
	if err := safePolicyText(policy.Name, 128, "name"); err != nil {
		return err
	}
	if err := safePolicyText(policy.WarningText, 500, "warning text"); err != nil {
		return err
	}
	if policy.PolicyURL != "" {
		if err := safePolicyText(policy.PolicyURL, 512, "policy URL"); err != nil {
			return err
		}
		parsed, err := url.Parse(policy.PolicyURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Host == "" {
			return fmt.Errorf("invalid channel policy URL")
		}
	}
	lists := []struct {
		label  string
		values []string
	}{
		{"activity action", policy.ActivityActions}, {"entity category", policy.EntityCategories}, {"endpoint user", policy.EndpointUsers},
		{"endpoint group", policy.EndpointGroups}, {"provider", policy.Providers}, {"destination", policy.Destinations},
	}
	for _, list := range lists {
		if _, err := clonePolicyList(list.values, list.label); err != nil {
			return err
		}
	}
	for _, action := range policy.ActivityActions {
		switch action {
		case "select", "copy", "upload", "write", "print", "open", "connect", "disconnect", "submit", "tool_call":
		default:
			return fmt.Errorf("invalid channel policy activity action")
		}
	}
	return nil
}

func policyScopeMatches(values []string, candidates ...string) bool {
	if len(values) == 0 {
		return true
	}
	for _, pattern := range values {
		for _, candidate := range candidates {
			if candidate == "" {
				continue
			}
			left := strings.ToLower(pattern)
			right := strings.ToLower(candidate)
			if left == right {
				return true
			}
			if channelPolicyWildcard.MatchString(left) && wildcardMatch(left, right) {
				return true
			}
		}
	}
	return false
}

func wildcardMatch(pattern, value string) bool {
	expression := "^" + regexp.QuoteMeta(pattern) + "$"
	expression = strings.ReplaceAll(expression, `\*`, ".*")
	expression = strings.ReplaceAll(expression, `\?`, ".")
	matched, _ := regexp.MatchString(expression, value)
	return matched
}

func policySpecificity(policy ChannelPolicy) int {
	score := 0
	for _, values := range [][]string{policy.ActivityActions, policy.EntityCategories, policy.EndpointUsers, policy.EndpointGroups, policy.Providers, policy.Destinations} {
		if len(values) > 0 {
			score += len(values)
		}
	}
	return score
}

func channelPolicyMatches(policy ChannelPolicy, context ChannelPolicyContext) bool {
	if !policy.Enabled || policy.Channel != context.Channel {
		return false
	}
	if !policyScopeMatches(policy.ActivityActions, context.Action) {
		return false
	}
	if (policy.Action == "warn" || policy.Action == "block") && !context.HasFindings {
		return false
	}
	if !policyScopeMatches(policy.EntityCategories, context.DataCategories...) {
		return false
	}
	if len(policy.EntityCategories) == 0 && (policy.Action == "warn" || policy.Action == "block") && !context.HasFindings {
		return false
	}
	if !policyScopeMatches(policy.EndpointUsers, context.EndpointUser) {
		return false
	}
	if len(policy.EndpointGroups) > 0 {
		matched := false
		for _, group := range policy.EndpointGroups {
			if slices.ContainsFunc(context.EndpointGroups, func(candidate string) bool { return strings.EqualFold(candidate, group) }) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	if !policyScopeMatches(policy.Providers, context.Provider) {
		return false
	}
	return policyScopeMatches(policy.Destinations, context.Host, context.ServiceName)
}

func channelPolicyPrecedence(action string) int {
	switch action {
	case "block":
		return 4
	case "warn":
		return 3
	case "observe":
		return 2
	default:
		return 1
	}
}

// ValidateChannelPolicies validates a signed channel policy set without
// mutating engine state, so sync can reject bad manifests before applying.
func ValidateChannelPolicies(policies []ChannelPolicy) error {
	for _, policy := range policies {
		if err := validateChannelPolicy(policy); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) SetChannelPolicies(policies []ChannelPolicy, version string) error {
	if version == "" {
		return fmt.Errorf("channel policy version is required")
	}
	if err := ValidateChannelPolicies(policies); err != nil {
		return err
	}
	validated := make([]ChannelPolicy, 0, len(policies))
	for _, policy := range policies {
		policy.ActivityActions = append([]string(nil), policy.ActivityActions...)
		policy.EntityCategories = append([]string(nil), policy.EntityCategories...)
		policy.EndpointUsers = append([]string(nil), policy.EndpointUsers...)
		policy.EndpointGroups = append([]string(nil), policy.EndpointGroups...)
		policy.Providers = append([]string(nil), policy.Providers...)
		policy.Destinations = append([]string(nil), policy.Destinations...)
		validated = append(validated, policy)
	}
	e.policyMu.Lock()
	defer e.policyMu.Unlock()
	e.channelPolicies = validated
	e.channelPolicyVersion = version
	return nil
}

func (e *Engine) ChannelPolicies() []ChannelPolicy {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	return append([]ChannelPolicy(nil), e.channelPolicies...)
}

// PromptGateHold reports whether any enabled browser_prompt warn or block
// policy requires the extension to hold submission for a decision first.
func (e *Engine) PromptGateHold() bool {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	for _, policy := range e.channelPolicies {
		if policy.Enabled && policy.Channel == "browser_prompt" && (policy.Action == "warn" || policy.Action == "block") {
			return true
		}
	}
	return false
}

func (e *Engine) ChannelPolicyDecision(context ChannelPolicyContext) (ChannelPolicyDecision, bool) {
	e.policyMu.RLock()
	policies := append([]ChannelPolicy(nil), e.channelPolicies...)
	version := e.channelPolicyVersion
	e.policyMu.RUnlock()
	matches := make([]ChannelPolicy, 0)
	for _, policy := range policies {
		if channelPolicyMatches(policy, context) {
			matches = append(matches, policy)
		}
	}
	if len(matches) == 0 {
		return ChannelPolicyDecision{}, false
	}
	sort.SliceStable(matches, func(i, j int) bool {
		left := policySpecificity(matches[i])
		right := policySpecificity(matches[j])
		if left != right {
			return left > right
		}
		return channelPolicyPrecedence(matches[i].Action) > channelPolicyPrecedence(matches[j].Action)
	})
	policy := matches[0]
	return ChannelPolicyDecision{
		PolicyID: policy.ID, PolicyVersion: version, Action: policy.Action, WarningText: policy.WarningText, PolicyURL: policy.PolicyURL,
		OverrideAllowed: policy.OverrideAllowed, OverrideReasonRequired: policy.OverrideReasonRequired,
	}, true
}
