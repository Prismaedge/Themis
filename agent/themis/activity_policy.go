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
	channelPolicyExtension      = regexp.MustCompile(`^\.[a-z0-9][a-z0-9+_-]{0,15}$`)
	channelPolicyExtensionID    = regexp.MustCompile(`^(\*|[a-p]{32})$`)
)

type ChannelPolicy struct {
	ID                      string   `json:"id"`
	Priority                int      `json:"priority"`
	Name                    string   `json:"name,omitempty"`
	Channel                 string   `json:"channel"`
	RuleType                string   `json:"rule_type,omitempty"`
	EventType               string   `json:"event_type,omitempty"`
	Enabled                 bool     `json:"enabled"`
	Action                  string   `json:"action"`
	ActivityActions         []string `json:"activity_actions"`
	EntityCategories        []string `json:"entity_categories"`
	MinimumMatchCount       int      `json:"minimum_match_count"`
	EndpointUsers           []string `json:"endpoint_users"`
	EndpointGroups          []string `json:"endpoint_groups"`
	Providers               []string `json:"providers"`
	Destinations            []string `json:"destinations"`
	FileExtensions          []string `json:"file_extensions"`
	RiskCategories          []string `json:"risk_categories"`
	InternalAssetIDs        []string `json:"internal_asset_ids"`
	DataTypeIDs             []string `json:"data_type_ids"`
	FileProfileID           string   `json:"file_profile_id"`
	ExtensionIDs            []string `json:"extension_ids"`
	ExtensionStores         []string `json:"extension_stores"`
	ExtensionPermissions    []string `json:"extension_permissions"`
	Comments                string   `json:"comments"`
	WarningText             string   `json:"warning_text"`
	PolicyURL               string   `json:"policy_url"`
	OverrideAllowed         bool     `json:"override_allowed"`
	OverrideReasonRequired  bool     `json:"override_reason_required"`
	MinimumAgentVersion     string   `json:"minimum_agent_version"`
	LoggingEnabled          *bool    `json:"logging_enabled,omitempty"`
	ProtectedDestinations   []string `json:"protected_destinations,omitempty"`
	Exclusions              []string `json:"exclusions,omitempty"`
	ProtectedAssetIDs       []string `json:"protected_asset_ids,omitempty"`
	ExcludedAssetIDs        []string `json:"excluded_asset_ids,omitempty"`
	SafeSearch              *bool    `json:"safe_search,omitempty"`
	SearchReputation        *bool    `json:"search_reputation,omitempty"`
	IncognitoMode           string   `json:"incognito_mode,omitempty"`
	FileSizeLimitBytes      int64    `json:"file_size_limit_bytes,omitempty"`
	UploadSizeExceeded      string   `json:"upload_size_exceeded,omitempty"`
	DownloadSizeExceeded    string   `json:"download_size_exceeded,omitempty"`
	UploadInspectionError   string   `json:"upload_inspection_error,omitempty"`
	DownloadInspectionError string   `json:"download_inspection_error,omitempty"`
	UpdatedAt               string   `json:"updated_at"`
}

type ChannelPolicyMatch struct {
	Categories []string
	Count      int
}

type ChannelPolicyContext struct {
	Channel              string
	Action               string
	Provider             string
	Host                 string
	URL                  string
	ServiceName          string
	FileExtension        string
	RiskCategories       []string
	EndpointUser         string
	EndpointGroups       []string
	DataCategories       []string
	Matches              []ChannelPolicyMatch
	HasFindings          bool
	ExtensionID          string
	Store                string
	Permissions          []string
	FileSize             int64
	InspectionIncomplete bool
}

type ChannelPolicyDecision struct {
	PolicyID               string
	PolicyVersion          string
	Action                 string
	WarningText            string
	PolicyURL              string
	OverrideAllowed        bool
	OverrideReasonRequired bool
	LoggingEnabled         bool
	ReasonCode             string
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
	if policy.Priority < 0 {
		return fmt.Errorf("invalid channel policy priority")
	}
	if policy.MinimumMatchCount < 0 || policy.MinimumMatchCount > 1000 {
		return fmt.Errorf("invalid channel policy minimum match count")
	}
	switch policy.Channel {
	case "browser_upload", "browser_prompt", "browser_download", "browser_extension", "password_reuse", "phishing_protection", "clipboard", "usb", "file_access", "desktop_app", "print", "http", "mcp", "websocket", "web_access":
	default:
		return fmt.Errorf("invalid channel policy channel")
	}
	switch policy.Action {
	case "observe", "warn", "block", "prevent", "off":
	default:
		return fmt.Errorf("invalid channel policy action")
	}
	if policy.RuleType != "" {
		switch policy.RuleType {
		case "genai", "browse", "access", "browsing", "extensions":
		default:
			return fmt.Errorf("invalid channel policy rule type")
		}
	}
	if policy.EventType != "" {
		switch policy.EventType {
		case "file_upload", "file_download", "prompt", "paste", "copy", "access", "password_reuse", "phishing_event", "clipboard", "usb", "file_access", "desktop_app", "print", "http", "mcp", "websocket", "extension":
		default:
			return fmt.Errorf("invalid channel policy event type")
		}
	}
	if err := safePolicyText(policy.Comments, 500, "comments"); err != nil {
		return err
	}
	if policy.FileProfileID != "" && !channelPolicyIDPattern.MatchString(policy.FileProfileID) {
		return fmt.Errorf("invalid channel policy file profile")
	}
	if policy.FileSizeLimitBytes < 0 || policy.FileSizeLimitBytes > 1<<40 {
		return fmt.Errorf("invalid file size limit")
	}
	for _, action := range []string{policy.UploadSizeExceeded, policy.DownloadSizeExceeded, policy.UploadInspectionError, policy.DownloadInspectionError} {
		if action != "" && action != "allow" && action != "block" {
			return fmt.Errorf("invalid file profile failure action")
		}
	}
	if policy.FileSizeLimitBytes > 0 && policy.FileProfileID == "" {
		return fmt.Errorf("file size limit requires a file profile")
	}
	if policy.IncognitoMode != "" && policy.IncognitoMode != "none" && policy.IncognitoMode != "enable" && policy.IncognitoMode != "disable" {
		return fmt.Errorf("invalid incognito mode")
	}
	secureBrowsing := policy.Channel == "password_reuse" || policy.Channel == "phishing_protection"
	if !secureBrowsing && (policy.IncognitoMode != "none" && policy.IncognitoMode != "" || policy.SafeSearch != nil || policy.SearchReputation != nil || len(policy.ProtectedDestinations) > 0 || len(policy.Exclusions) > 0 || len(policy.ProtectedAssetIDs) > 0 || len(policy.ExcludedAssetIDs) > 0) {
		return fmt.Errorf("secure browsing settings require a secure browsing policy")
	}
	for _, id := range append(append(append(append([]string(nil), policy.InternalAssetIDs...), policy.DataTypeIDs...), policy.ProtectedAssetIDs...), policy.ExcludedAssetIDs...) {
		if !channelPolicyIDPattern.MatchString(id) {
			return fmt.Errorf("invalid channel policy object reference")
		}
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
		{"endpoint group", policy.EndpointGroups}, {"provider", policy.Providers}, {"destination", policy.Destinations}, {"file extension", policy.FileExtensions}, {"risk category", policy.RiskCategories},
		{"internal asset ID", policy.InternalAssetIDs}, {"data type ID", policy.DataTypeIDs},
		{"protected destination", policy.ProtectedDestinations}, {"exclusion", policy.Exclusions}, {"protected asset ID", policy.ProtectedAssetIDs}, {"excluded asset ID", policy.ExcludedAssetIDs},
		{"extension ID", policy.ExtensionIDs}, {"extension store", policy.ExtensionStores}, {"extension permission", policy.ExtensionPermissions},
	}
	for _, list := range lists {
		if _, err := clonePolicyList(list.values, list.label); err != nil {
			return err
		}
	}
	for _, extension := range policy.FileExtensions {
		if !channelPolicyExtension.MatchString(extension) {
			return fmt.Errorf("invalid channel policy file extension")
		}
	}
	for _, id := range policy.ExtensionIDs {
		if !channelPolicyExtensionID.MatchString(id) {
			return fmt.Errorf("invalid channel policy extension ID")
		}
	}
	for _, store := range policy.ExtensionStores {
		switch store {
		case "local", "chrome_web_store", "edge_add_ons":
		default:
			return fmt.Errorf("invalid channel policy extension store")
		}
	}
	for _, permission := range policy.ExtensionPermissions {
		switch permission {
		case "nativeMessaging", "storage":
		default:
			return fmt.Errorf("invalid channel policy extension permission")
		}
	}
	for _, action := range policy.ActivityActions {
		switch action {
		case "select", "copy", "paste", "upload", "download", "write", "print", "open", "connect", "disconnect", "submit", "tool_call":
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

func ChannelPolicyMatchesFromFindings(findings []Finding) []ChannelPolicyMatch {
	result := make([]ChannelPolicyMatch, 0, len(findings))
	for _, finding := range findings {
		seen := make(map[string]struct{})
		categories := make([]string, 0, len(finding.DataCategories)+2)
		for _, value := range append([]string{finding.Kind, finding.RuleID}, finding.DataCategories...) {
			if value == "" {
				continue
			}
			if _, exists := seen[value]; exists {
				continue
			}
			seen[value] = struct{}{}
			categories = append(categories, value)
		}
		count := finding.MatchCount
		if count <= 0 {
			count = 1
		}
		result = append(result, ChannelPolicyMatch{Categories: categories, Count: count})
	}
	return result
}

func channelPolicyMinimumMatches(policy ChannelPolicy, context ChannelPolicyContext) bool {
	minimum := policy.MinimumMatchCount
	if minimum <= 1 {
		return true
	}
	total := 0
	for _, match := range context.Matches {
		if match.Count <= 0 {
			continue
		}
		if len(policy.EntityCategories) == 0 || policyScopeMatches(policy.EntityCategories, match.Categories...) {
			total += match.Count
		}
	}
	return total >= minimum
}

func policySpecificity(policy ChannelPolicy) int {
	score := 0
	for _, values := range [][]string{policy.ActivityActions, policy.EntityCategories, policy.EndpointUsers, policy.EndpointGroups, policy.Providers, policy.Destinations, policy.FileExtensions, policy.RiskCategories, policy.ExtensionIDs, policy.ExtensionStores, policy.ExtensionPermissions} {
		if len(values) > 0 {
			score += len(values)
		}
	}
	for _, destination := range policy.Destinations {
		if !channelPolicyWildcard.MatchString(destination) {
			score++
		}
		if strings.Contains(destination, "/") {
			score++
		}
	}
	return score
}

func fileProfileFailure(policy ChannelPolicy, context ChannelPolicyContext) (string, string, bool) {
	if policy.FileProfileID == "" || context.Channel != "browser_upload" && context.Channel != "browser_download" {
		return "", "", false
	}
	failure := ""
	action := ""
	if policy.FileSizeLimitBytes > 0 && context.FileSize > policy.FileSizeLimitBytes {
		failure = "file_size_exceeded"
		if context.Action == "upload" {
			action = policy.UploadSizeExceeded
		} else if context.Action == "download" {
			action = policy.DownloadSizeExceeded
		}
	} else if context.InspectionIncomplete {
		failure = "inspection_incomplete"
		if context.Action == "upload" {
			action = policy.UploadInspectionError
		} else if context.Action == "download" {
			action = policy.DownloadInspectionError
		}
	}
	if failure == "" {
		return "", "", false
	}
	if action == "block" {
		return "block", failure, true
	}
	return "off", failure + "_open", true
}

func channelPolicyNeedsFindings(policy ChannelPolicy) bool {
	if policy.Action != "warn" && policy.Action != "block" && policy.Action != "prevent" {
		return false
	}
	if policy.Channel == "web_access" || policy.Channel == "browser_extension" || policy.Channel == "password_reuse" || len(policy.FileExtensions) > 0 {
		return false
	}
	// Block is an unconditional file-action control. Prevent and Ask require
	// selected data-type evidence, as do content-inspection policies.
	if policy.Action == "block" && (policy.Channel == "browser_upload" || policy.Channel == "browser_download") {
		return false
	}
	return true
}

func channelPolicyMatches(policy ChannelPolicy, context ChannelPolicyContext) bool {
	if len(policy.Exclusions) > 0 && policyScopeMatches(policy.Exclusions, context.Host, context.URL) {
		return false
	}
	if !policy.Enabled || policy.Channel != context.Channel {
		return false
	}
	if policy.Channel == "password_reuse" && !context.HasFindings {
		return false
	}
	_, _, fileFailure := fileProfileFailure(policy, context)
	if !policyScopeMatches(policy.ActivityActions, context.Action) {
		return false
	}
	if channelPolicyNeedsFindings(policy) && !context.HasFindings {
		if _, _, failed := fileProfileFailure(policy, context); !failed {
			return false
		}
	}
	if !fileFailure && !policyScopeMatches(policy.EntityCategories, context.DataCategories...) {
		return false
	}
	if !fileFailure && !channelPolicyMinimumMatches(policy, context) {
		return false
	}
	if len(policy.EntityCategories) == 0 && channelPolicyNeedsFindings(policy) && !context.HasFindings {
		if _, _, failed := fileProfileFailure(policy, context); !failed {
			return false
		}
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
	return policyScopeMatches(policy.Destinations, context.Host, context.ServiceName, context.URL) &&
		policyScopeMatches(policy.FileExtensions, context.FileExtension) && policyScopeMatches(policy.RiskCategories, context.RiskCategories...) &&
		policyScopeMatches(policy.ExtensionIDs, context.ExtensionID) && policyScopeMatches(policy.ExtensionStores, context.Store) &&
		policyScopeMatches(policy.ExtensionPermissions, context.Permissions...)
}

func channelPolicyPrecedence(action string) int {
	switch action {
	case "block", "prevent":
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
	explicitPriorities := 0
	seenPriorities := make(map[int]bool)
	for _, policy := range policies {
		if err := validateChannelPolicy(policy); err != nil {
			return err
		}
		if policy.Priority > 0 {
			explicitPriorities++
			if seenPriorities[policy.Priority] {
				return fmt.Errorf("duplicate channel policy priority")
			}
			seenPriorities[policy.Priority] = true
		}
	}
	if explicitPriorities > 0 && explicitPriorities != len(policies) {
		return fmt.Errorf("channel policy priorities must be complete or all legacy zero values")
	}
	return nil
}

func orderChannelPolicies(policies []ChannelPolicy) {
	if len(policies) == 0 {
		return
	}
	if policies[0].Priority == 0 {
		// Migration path for pre-priority manifests and direct API callers:
		// preserve the former specificity/action ordering once, then pin it.
		sort.SliceStable(policies, func(i, j int) bool {
			left := policySpecificity(policies[i])
			right := policySpecificity(policies[j])
			if left != right {
				return left > right
			}
			return channelPolicyPrecedence(policies[i].Action) > channelPolicyPrecedence(policies[j].Action)
		})
	} else {
		sort.SliceStable(policies, func(i, j int) bool { return policies[i].Priority < policies[j].Priority })
	}
	for index := range policies {
		policies[index].Priority = index + 1
	}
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
		policy.FileExtensions = append([]string(nil), policy.FileExtensions...)
		policy.RiskCategories = append([]string(nil), policy.RiskCategories...)
		policy.InternalAssetIDs = append([]string(nil), policy.InternalAssetIDs...)
		policy.DataTypeIDs = append([]string(nil), policy.DataTypeIDs...)
		policy.ExtensionIDs = append([]string(nil), policy.ExtensionIDs...)
		policy.ExtensionStores = append([]string(nil), policy.ExtensionStores...)
		policy.ExtensionPermissions = append([]string(nil), policy.ExtensionPermissions...)
		policy.ProtectedDestinations = append([]string(nil), policy.ProtectedDestinations...)
		policy.Exclusions = append([]string(nil), policy.Exclusions...)
		policy.ProtectedAssetIDs = append([]string(nil), policy.ProtectedAssetIDs...)
		policy.ExcludedAssetIDs = append([]string(nil), policy.ExcludedAssetIDs...)
		for index := range policy.FileExtensions {
			policy.FileExtensions[index] = strings.ToLower(policy.FileExtensions[index])
		}
		validated = append(validated, policy)
	}
	orderChannelPolicies(validated)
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
		if policy.Enabled && policy.Channel == "browser_prompt" && (policy.Action == "warn" || policy.Action == "block" || policy.Action == "prevent") {
			return true
		}
	}
	return false
}

func (e *Engine) DownloadPolicyEnabled() bool {
	e.policyMu.RLock()
	defer e.policyMu.RUnlock()
	if !e.browserPolicy.DownloadsEnabled {
		return false
	}
	for _, policy := range e.channelPolicies {
		if policy.Enabled && policy.Channel == "browser_download" {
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
	for _, policy := range policies {
		if !channelPolicyMatches(policy, context) {
			continue
		}
		decision := ChannelPolicyDecision{
			PolicyID: policy.ID, PolicyVersion: version, Action: policy.Action, WarningText: policy.WarningText, PolicyURL: policy.PolicyURL,
			OverrideAllowed: policy.OverrideAllowed, OverrideReasonRequired: policy.OverrideReasonRequired,
			LoggingEnabled: policy.LoggingEnabled == nil || *policy.LoggingEnabled,
		}
		if failureAction, reason, failed := fileProfileFailure(policy, context); failed && !(policy.Action == "block" && !channelPolicyNeedsFindings(policy)) {
			decision.Action, decision.ReasonCode = failureAction, reason
		}
		return decision, true
	}
	return ChannelPolicyDecision{}, false
}
