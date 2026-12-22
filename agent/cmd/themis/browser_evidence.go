package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/attachment"
	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/internal/hkid"
	"github.com/Prismaedge/Themis/agent/internal/proxy"
	"github.com/Prismaedge/Themis/agent/themis"
)

func completeBrowserObservation(ctx context.Context, engine *themis.Engine, attempt CompletedAttempt) browserproto.Response {
	return completeBrowserObservationWithWarnings(ctx, engine, attempt, nil)
}

func completeBrowserObservationWithWarnings(ctx context.Context, engine *themis.Engine, attempt CompletedAttempt, warnings *browserWarningStore) browserproto.Response {
	response := browserproto.Response{SchemaVersion: 1, AttemptID: attempt.Message.AttemptID, ArtifactID: attempt.Message.ArtifactID, Status: browserproto.StatusObserved, ReasonCode: "ok"}
	snapshot := engine.BrowserScanSnapshot()
	provider, host := browserProviderAndHost(attempt.Message.Provider)
	coverage := "full"
	if attempt.Message.ArtifactKind == "prompt" {
		attempt.Message.ContentSHA256 = themis.BrowserPromptFingerprint(string(attempt.Content))
	}
	if attempt.Message.ContentSHA256 == "" {
		digest := sha256.Sum256(attempt.Content)
		attempt.Message.ContentSHA256 = hex.EncodeToString(digest[:])
	}
	result := scanBrowserUpload(ctx, snapshot, attempt, host)
	coverage, response.Status, response.ReasonCode = browserInspectionCoverage(result, attempt.Message.ArtifactKind)
	findings := browserObservationFindings(result, attempt.Content)
	evidence := &themis.BrowserEvidence{
		AttemptID: attempt.Message.AttemptID, ArtifactID: attempt.Message.ArtifactID,
		Provider: attempt.Message.Provider, Action: attempt.Message.Action, ArtifactKind: attempt.Message.ArtifactKind,
		ExtensionVersion: attempt.Message.ExtensionVersion, ContentSHA256: attempt.Message.ContentSHA256,
		MediaType: attempt.Message.MediaType, SizeBytes: attempt.Message.DeclaredSize,
		Coverage: coverage, ReasonCode: response.ReasonCode, CorrelationState: "pending",
		CapturedAt: attempt.StartedAt.UTC(), CompletedAt: attempt.EndedAt.UTC(),
	}
	decision := themis.Decision{
		ID: "browser:" + attempt.Message.ArtifactID, SessionID: "browser:" + attempt.Message.AttemptID,
		Verdict: themis.VerdictAllow, Transport: themis.TransportHTTP, Direction: themis.DirectionOutbound,
		Attribution:        themis.Attribution{Provider: provider, ServiceName: provider, Channel: "browser_extension", Evidence: "native_messaging", Confidence: 0.98, IdentitySource: "verified-local-extension"},
		ContentFingerprint: attempt.Message.ContentSHA256,
		Findings:           findings,
		Coverage:           themis.Coverage{Mediated: false, ContentInspected: coverage == "full", Note: "Browser sensor observation; mediated network decision remains primary"},
		BrowserEvidence:    evidence, CreatedAt: attempt.EndedAt.UTC(),
	}
	event := themis.Event{EventID: "browser:" + attempt.Message.AttemptID, OccurredAt: attempt.EndedAt.UTC(), Decision: decision, PolicyHash: snapshot.PolicyHash}
	var signedChannel *themis.ChannelPolicyDecision
	if attempt.Message.ArtifactKind == "attachment" {
		action := "allow"
		reason := response.ReasonCode
		browserPolicy := snapshot.BrowserPolicy
		if browserPolicy.Action == "" {
			browserPolicy.Action = "observe"
		}
		if browserPolicy.FailureMode == "" {
			browserPolicy.FailureMode = "fail_open"
		}
		if len(findings) > 0 {
			action = "observe"
		}
		if browserPolicy.Action == "block" && len(findings) > 0 {
			action, reason = "block", "sensitive_data"
		} else if browserPolicy.Action == "block" && response.Status != browserproto.StatusObserved && browserPolicy.FailureMode == "fail_closed" {
			action = "block"
		}
		policyAction := browserPolicy.Action
		var warnDecision *themis.ChannelPolicyDecision
		// A matched signed channel policy governs this channel and supersedes
		// the legacy single browser projection for the decision response.
		channelContext := themis.ChannelPolicyContext{
			Channel:              "browser_upload",
			Action:               browserChannelActivityAction(attempt.Message.Action),
			Provider:             attempt.Message.Provider,
			Host:                 host,
			ServiceName:          host,
			FileExtension:        strings.ToLower(attempt.Message.FileExtension),
			EndpointUser:         snapshot.EndpointUser,
			DataCategories:       browserFindingCategories(findings),
			Matches:              themis.ChannelPolicyMatchesFromFindings(findings),
			HasFindings:          len(findings) > 0,
			FileSize:             int64(attempt.Message.DeclaredSize),
			InspectionIncomplete: response.Status != browserproto.StatusObserved,
		}
		if channelDecision, matched := engine.ChannelPolicyDecision(channelContext); matched {
			signedChannel = &channelDecision
			policyAction = channelDecision.Action
			switch channelDecision.Action {
			case "off":
				action, reason = "allow", "policy_off"
			case "observe":
				action, reason = "observe", response.ReasonCode
			case "block", "prevent":
				action, reason = "block", "policy_restricted"
				if len(findings) > 0 {
					reason = "sensitive_data"
				}
			case "warn":
				action, reason = "warn", "policy_warn"
				warnDecision = &channelDecision
			}
		}
		expires := time.Now().UTC().Add(30 * time.Second)
		response.Decision = &browserproto.BrowserDecision{
			Action: action, PolicyHash: snapshot.PolicyHash, PolicyAction: policyAction, ReasonCode: reason,
			AllowContinue: action != "block" && action != "warn", FailClosed: browserPolicy.FailureMode == "fail_closed",
			ExpiresAt: expires, ContentFingerprint: attempt.Message.ContentSHA256,
			Findings: browserDecisionFindings(findings),
		}
		if warnDecision != nil {
			recordWarnDecision(attempt, &response, *warnDecision, snapshot.EndpointUser, expires, warnings)
		}
	} else if attempt.Message.ArtifactKind == "prompt" {
		// Prompt gating has no legacy projection: only a matched signed
		// browser_prompt policy produces a decision. The extension holds
		// submission until this response arrives when its gate hint is set.
		channelContext := themis.ChannelPolicyContext{
			Channel:        "browser_prompt",
			Action:         browserChannelActivityAction(attempt.Message.Action),
			Provider:       attempt.Message.Provider,
			Host:           host,
			ServiceName:    host,
			EndpointUser:   snapshot.EndpointUser,
			DataCategories: browserFindingCategories(findings),
			Matches:        themis.ChannelPolicyMatchesFromFindings(findings),
			HasFindings:    len(findings) > 0,
		}
		if channelDecision, matched := engine.ChannelPolicyDecision(channelContext); matched {
			signedChannel = &channelDecision
			action := "observe"
			reason := response.ReasonCode
			var warnDecision *themis.ChannelPolicyDecision
			switch channelDecision.Action {
			case "off":
				action, reason = "allow", "policy_off"
			case "block", "prevent":
				action, reason = "block", "sensitive_data"
			case "warn":
				action, reason = "warn", "policy_warn"
				warnDecision = &channelDecision
			}
			expires := time.Now().UTC().Add(30 * time.Second)
			response.Decision = &browserproto.BrowserDecision{
				Action: action, PolicyHash: snapshot.PolicyHash, PolicyAction: channelDecision.Action, ReasonCode: reason,
				AllowContinue: action != "block" && action != "warn", FailClosed: snapshot.BrowserPolicy.FailureMode == "fail_closed",
				ExpiresAt: expires, ContentFingerprint: attempt.Message.ContentSHA256,
				Findings: browserDecisionFindings(findings),
			}
			if warnDecision != nil {
				recordWarnDecision(attempt, &response, *warnDecision, snapshot.EndpointUser, expires, warnings)
			}
		}
	}
	if signedChannel != nil {
		response.Decision.PolicyID = signedChannel.PolicyID
		if signedChannel.ReasonCode != "" {
			response.Decision.ReasonCode = signedChannel.ReasonCode
		}
		if response.Decision.Action == "block" {
			event.Decision.Verdict = themis.VerdictBlock
		}
		event.Decision.Findings = append(event.Decision.Findings, themis.Finding{
			Source: "themis", Kind: attempt.Message.ArtifactKind, RuleID: signedChannel.PolicyID, Severity: "medium", Action: signedChannel.Action,
			Description: "Signed browser DLP policy matched; matched content withheld", Confidence: 1, ConfidenceBasis: "signed_channel_policy", PolicyVersion: signedChannel.PolicyVersion,
		})
		event.PolicyHash = signedChannel.PolicyVersion
	}
	if signedChannel == nil || signedChannel.LoggingEnabled {
		if err := engine.ExportMediated(ctx, event); err != nil {
			response.Status, response.ReasonCode = browserproto.StatusUnavailable, "agent_unavailable"
		}
	}
	return response
}

// recordWarnDecision attaches safe warn metadata and retains the bounded,
// expiring server-side warning used to validate a later override.
func recordWarnDecision(attempt CompletedAttempt, response *browserproto.Response, channelDecision themis.ChannelPolicyDecision, endpointUser string, expires time.Time, warnings *browserWarningStore) {
	response.Decision.PolicyID = channelDecision.PolicyID
	response.Decision.WarningText = channelDecision.WarningText
	response.Decision.PolicyURL = channelDecision.PolicyURL
	response.Decision.OverrideAllowed = channelDecision.OverrideAllowed
	response.Decision.OverrideReasonRequired = channelDecision.OverrideReasonRequired
	warnings.put(browserWarning{
		attemptID: attempt.Message.AttemptID, artifactID: attempt.Message.ArtifactID,
		provider: attempt.Message.Provider, action: attempt.Message.Action, artifactKind: attempt.Message.ArtifactKind,
		mediaType: attempt.Message.MediaType, declaredSize: attempt.Message.DeclaredSize,
		fingerprint: attempt.Message.ContentSHA256, decision: *response.Decision,
		policyVersion: channelDecision.PolicyVersion, endpointUser: endpointUser, suppressLogging: !channelDecision.LoggingEnabled, expires: expires,
	})
}

// browserChannelActivityAction maps capture actions onto signed channel
// policy activity actions; file selection and drop both express upload intent.
func browserChannelActivityAction(action string) string {
	switch action {
	case "file_select", "drop":
		return "upload"
	default:
		return action
	}
}

func browserFindingCategories(findings []themis.Finding) []string {
	seen := make(map[string]struct{})
	result := make([]string, 0)
	for _, finding := range findings {
		for _, category := range append([]string{finding.Kind, finding.RuleID}, finding.DataCategories...) {
			if category == "" {
				continue
			}
			if _, exists := seen[category]; exists {
				continue
			}
			seen[category] = struct{}{}
			result = append(result, category)
		}
	}
	return result
}

var supportedBrowserUploadExtensions = map[string]struct{}{
	".doc": {}, ".docx": {}, ".xls": {}, ".xlsx": {}, ".ppt": {}, ".pptx": {},
	".pdf": {}, ".txt": {}, ".csv": {},
}

func scanBrowserUpload(ctx context.Context, snapshot themis.BrowserScanSnapshot, attempt CompletedAttempt, host string) proxy.BodyScanResult {
	extension := strings.ToLower(attempt.Message.FileExtension)
	if attempt.Message.ArtifactKind == "attachment" && extension != "" {
		if _, supported := supportedBrowserUploadExtensions[extension]; !supported {
			return incompleteBrowserUpload(ctx, attempt, extension)
		}
	}
	requiresExtraction := extension == ".pdf" || extension == ".doc" || extension == ".xls" || extension == ".ppt"
	if !requiresExtraction {
		return proxy.ScanBrowserArtifact(ctx, snapshot.Config, snapshot.Scanner, attempt.Content, attempt.Message.MediaType, host)
	}
	var text []byte
	if attempt.Message.InspectionTextBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(attempt.Message.InspectionTextBase64)
		if err != nil || len(decoded) == 0 || len(decoded) > browserproto.MaxInspectionTextBytes {
			return incompleteBrowserUpload(ctx, attempt, extension)
		}
		text = decoded
	} else {
		if extension == ".pdf" {
			return incompleteBrowserUpload(ctx, attempt, extension)
		}
		extracted, err := readLegacyOfficeText(ctx, attempt.Content, extension)
		if err != nil {
			return incompleteBrowserUpload(ctx, attempt, extension)
		}
		text = extracted
	}
	result := proxy.ScanBrowserArtifact(ctx, snapshot.Config, snapshot.Scanner, text, "text/plain", host)
	evidence := attachment.Inspect(ctx, attempt.Content, attachment.Options{MaxBytes: browserproto.MaxAttachmentBytes, ContentType: attempt.Message.MediaType})
	evidence.Format = strings.TrimPrefix(extension, ".")
	evidence.Complete = true
	evidence.Coverage = "full"
	evidence.Reason = ""
	result.Attachment = &evidence
	return result
}

func incompleteBrowserUpload(ctx context.Context, attempt CompletedAttempt, extension string) proxy.BodyScanResult {
	evidence := attachment.Inspect(ctx, attempt.Content, attachment.Options{MaxBytes: browserproto.MaxAttachmentBytes, ContentType: attempt.Message.MediaType})
	evidence.Format = strings.TrimPrefix(extension, ".")
	evidence.Complete = false
	evidence.Coverage = "metadata_only"
	evidence.Reason = "supported text extraction is unavailable"
	return proxy.BodyScanResult{Clean: false, Attachment: &evidence, FileInspectionIncomplete: "text_extraction"}
}

func browserDecisionFindings(findings []themis.Finding) []browserproto.BrowserFinding {
	if len(findings) > 32 {
		findings = findings[:32]
	}
	result := make([]browserproto.BrowserFinding, 0, len(findings))
	for _, finding := range findings {
		severity := finding.Severity
		if severity == "" {
			severity = "unknown"
		}
		result = append(result, browserproto.BrowserFinding{
			Source: finding.Source, Kind: finding.Kind, RuleID: finding.RuleID, Severity: severity,
			DataCategories: append([]string(nil), finding.DataCategories...),
		})
	}
	return result
}

func browserProviderAndHost(provider string) (name, host string) {
	switch provider {
	case "gemini":
		return "Gemini", "gemini.google.com"
	case "microsoft_copilot":
		return "Microsoft Copilot", "copilot.cloud.microsoft"
	case "gmail":
		return "Gmail", "mail.google.com"
	case "outlook":
		return "Outlook", "outlook.office.com"
	case "facebook":
		return "Facebook", "facebook.com"
	case "onedrive":
		return "OneDrive", "onedrive.live.com"
	case "google_drive":
		return "Google Drive", "drive.google.com"
	default:
		return "Unclassified", ""
	}
}

func browserInspectionCoverage(result proxy.BodyScanResult, kind string) (coverage, status, reason string) {
	coverage, status, reason = "full", browserproto.StatusObserved, "ok"
	if kind == "attachment" && result.Attachment != nil && !result.Attachment.Complete {
		coverage = result.Attachment.Coverage
	}
	if result.FileInspectionIncomplete != "" || result.ScanError != "" || coverage != "full" {
		status, reason = browserproto.StatusIncomplete, "unsupported"
	}
	if coverage == "partial" {
		status, reason = browserproto.StatusIncomplete, "unsupported"
	}
	if coverage == "metadata_only" && result.Attachment != nil && strings.Contains(result.Attachment.Reason, "budget") {
		status, reason = browserproto.StatusIncomplete, "over_budget"
	}
	return coverage, status, reason
}

func browserObservationFindings(result proxy.BodyScanResult, content []byte) []themis.Finding {
	findings := make([]themis.Finding, 0, len(result.DLPMatches)+len(result.InjectionMatches)+1)
	// One browser artifact gets one summarized finding per detector. Scanner
	// views may report the same detection under different encoding labels;
	// MatchCount retains only the privacy-safe number of validated matches.
	dlpCounts := make(map[string]int)
	for _, match := range result.DLPMatches {
		dlpCounts[match.PatternName]++
	}
	seenDLP := make(map[string]struct{})
	for _, match := range result.DLPMatches {
		if _, exists := seenDLP[match.PatternName]; exists {
			continue
		}
		seenDLP[match.PatternName] = struct{}{}
		findings = append(findings, themis.Finding{Source: "pipelock", Kind: "secret_or_dlp", RuleID: match.PatternName, Severity: match.Severity, Action: "observe", Description: "Pipelock browser-sensor finding; matched content withheld", DataCategories: browserDLPMatchCategories(match.PatternName), MatchCount: browserDLPMatchCount(match.PatternName, dlpCounts[match.PatternName], content)})
	}
	injectionCounts := make(map[string]int)
	for _, match := range result.InjectionMatches {
		injectionCounts[match.PatternName]++
	}
	seenInjection := make(map[string]struct{})
	for _, match := range result.InjectionMatches {
		if _, exists := seenInjection[match.PatternName]; exists {
			continue
		}
		seenInjection[match.PatternName] = struct{}{}
		findings = append(findings, themis.Finding{Source: "pipelock", Kind: "prompt_injection", RuleID: match.PatternName, Severity: "high", Action: "observe", Description: "Pipelock browser-sensor injection finding; matched content withheld", MatchCount: injectionCounts[match.PatternName]})
	}
	if result.Attachment != nil {
		categories := browserAttachmentCategories(result.Attachment)
		if len(findings) == 0 && result.Attachment.Restricted {
			findings = append(findings, themis.Finding{Source: "pipelock", Kind: "secret_or_dlp", RuleID: "structured_attachment", Severity: "high", Action: "observe", Description: "Structured sensitive attachment evidence; source content withheld", DataCategories: categories, Attachment: result.Attachment})
		} else if len(findings) > 0 {
			findings[0].Attachment = result.Attachment
			findings[0].DataCategories = append(findings[0].DataCategories, categories...)
		}
	}
	return findings
}

var browserHKIDCandidate = regexp.MustCompile(hkid.Pattern)

func browserDLPMatchCount(patternName string, summarized int, content []byte) int {
	if patternName != "Hong Kong Identity Card" {
		return summarized
	}
	// Scanner views intentionally collapse repeated detector findings. Count the
	// same checksum-validated candidates in the bounded source artifact without
	// retaining or exporting any matched value.
	text := string(content)
	count := 0
	for len(text) > 0 {
		location := browserHKIDCandidate.FindStringIndex(text)
		if location == nil {
			break
		}
		if hkid.Valid(text[location[0]:location[1]]) {
			count++
		}
		text = text[location[1]:]
	}
	if count > summarized {
		return count
	}
	return summarized
}

func browserDLPMatchCategories(patternName string) []string {
	if patternName == "Hong Kong Identity Card" {
		return []string{"HKID"}
	}
	return nil
}

func browserAttachmentCategories(evidence *attachment.Evidence) []string {
	categories := make(map[string]bool)
	for _, column := range evidence.SensitiveColumns {
		for _, category := range column.Categories {
			switch category {
			case "customer_identifier":
				categories["customer_data"], categories["pii"] = true, true
			case "employment":
				categories["employee_data"] = true
			case "financial":
				categories["financial_data"] = true
			case "health":
				categories["phi"] = true
			default:
				categories["pii"] = true
			}
		}
	}
	result := make([]string, 0, len(categories))
	for category := range categories {
		result = append(result, category)
	}
	return result
}
