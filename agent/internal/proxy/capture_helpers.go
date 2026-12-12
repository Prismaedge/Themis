// Copyright 2026 Josh Waldrep
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"github.com/Prismaedge/Themis/agent/internal/capture"
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/receipt"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

// urlResultToFindings converts a scanner.Result (URL pipeline) to capture findings.
// Returns nil for allowed results to avoid allocating an empty slice.
func urlResultToFindings(r scanner.Result) []capture.Finding {
	if r.Allowed {
		return nil
	}
	return []capture.Finding{{
		Kind:        capture.KindDLP,
		PatternName: r.Scanner,
		Action:      config.ActionBlock,
	}}
}

// dlpMatchesToFindings converts scanner.TextDLPMatch slice to capture findings.
func dlpMatchesToFindings(matches []scanner.TextDLPMatch) []capture.Finding {
	if len(matches) == 0 {
		return nil
	}
	findings := make([]capture.Finding, len(matches))
	for i, m := range matches {
		findings[i] = capture.Finding{
			Kind:        capture.KindDLP,
			PatternName: m.PatternName,
			Severity:    m.Severity,
			Encoded:     m.Encoded,
			Action:      config.ActionBlock,
		}
	}
	return findings
}

// responseMatchesToFindings converts scanner.ResponseMatch slice to capture findings.
func responseMatchesToFindings(matches []scanner.ResponseMatch, action string) []capture.Finding {
	if len(matches) == 0 {
		return nil
	}
	findings := make([]capture.Finding, len(matches))
	for i, m := range matches {
		findings[i] = capture.Finding{
			Kind:        capture.KindInjection,
			PatternName: m.PatternName,
			MatchText:   m.MatchText,
			Action:      action,
		}
	}
	return findings
}

// responseCaptureAction retains advisory evidence on an otherwise clean scan.
func responseCaptureAction(result scanner.ResponseScanResult, action string) string {
	if result.Clean && len(result.WarnedMatches) > 0 {
		return config.ActionWarn
	}
	return action
}

// responseCaptureFindings records enforcing and advisory findings separately.
func responseCaptureFindings(result scanner.ResponseScanResult, action string) []capture.Finding {
	return append(responseMatchesToFindings(result.Matches, action), responseMatchesToFindings(result.WarnedMatches, config.ActionWarn)...)
}

// ceeResultToFindings converts a ceeResult to capture findings.
func ceeResultToFindings(res ceeResult) []capture.Finding {
	if !res.EntropyHit && !res.FragmentHit && !res.Blocked {
		return nil
	}
	var findings []capture.Finding
	if res.EntropyHit {
		findings = append(findings, capture.Finding{
			Kind:   capture.KindCEE,
			Action: config.ActionBlock,
		})
	}
	if res.FragmentHit {
		findings = append(findings, capture.Finding{
			Kind:   capture.KindCEE,
			Action: config.ActionBlock,
		})
	}
	return findings
}

// bodyScanToFindings converts a BodyScanResult to capture findings.
func bodyScanToFindings(r BodyScanResult) []capture.Finding {
	var findings []capture.Finding
	if r.Attachment != nil && (r.Attachment.Restricted || !r.Attachment.Complete) {
		patternName := "attachment_inspection_incomplete"
		severity := "high"
		action := config.ActionWarn
		if r.Attachment.Restricted {
			patternName = "attachment_bulk_sensitive_data"
			severity = "critical"
			action = config.ActionBlock
		}
		findings = append(findings, capture.Finding{Kind: capture.KindDLP, PatternName: patternName, Severity: severity, Action: action, Attachment: r.Attachment})
	}
	if r.Clean {
		return findings
	}
	for _, m := range r.DLPMatches {
		findings = append(findings, capture.Finding{
			Kind:        capture.KindDLP,
			PatternName: m.PatternName,
			Severity:    m.Severity,
			Encoded:     m.Encoded,
			Action:      config.ActionBlock,
		})
	}
	for _, f := range r.AddressFindings {
		findings = append(findings, capture.Finding{
			Kind:        capture.KindAddressProtection,
			AddrVerdict: f.Explanation,
			Action:      f.Action,
		})
	}
	for _, m := range r.InjectionMatches {
		findings = append(findings, capture.Finding{
			Kind:        capture.KindInjection,
			PatternName: m.PatternName,
			MatchText:   m.MatchText,
			Action:      config.ActionBlock,
		})
	}
	if r.EntropyFinding != nil {
		action := r.EntropyAction
		if action == "" {
			action = r.Action
		}
		findings = append(findings, capture.Finding{
			Kind:        capture.KindContentEntropy,
			PatternName: scannerLabelBodyEntropy,
			Action:      action,
		})
	}
	return findings
}

func captureHTTPActionClass(method string) string {
	return string(receipt.ClassifyHTTP(method))
}

// captureOutcome maps an effective action to a capture outcome constant.
func captureOutcome(effectiveAction string, clean bool) string {
	if clean {
		return capture.OutcomeClean
	}
	switch effectiveAction {
	case config.ActionBlock:
		return capture.OutcomeBlocked
	case config.ActionWarn:
		return capture.OutcomeWarned
	case config.ActionStrip:
		return capture.OutcomeStripped
	case config.ActionRedirect:
		return capture.OutcomeRedirected
	case config.ActionAllow, config.ActionForward:
		return capture.OutcomeClean
	default:
		return capture.OutcomeBlocked
	}
}
