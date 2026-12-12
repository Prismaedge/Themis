// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/Prismaedge/Themis/agent/internal/audit"
	"github.com/Prismaedge/Themis/agent/internal/blockreason"
	"github.com/Prismaedge/Themis/agent/internal/capture"
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

type copilotResumableRequestContext struct {
	endpoint         string
	endpointOriginal string
	agent            string
	profile          string
	requestID        string
	transport        string
	cfg              *config.Config
	scanner          *scanner.Scanner
	logContext       audit.LogContext
	redaction        *redactionRuntime
	onDropped        func(scanner.TextDLPMatch, string)
	onAudienceAllow  func(scanner.CredentialAudienceAllow) error
}

func (p *Proxy) observeCopilotGraphResponse(endpoint string, req *http.Request, resp *http.Response) error {
	if p.copilotUploads == nil {
		return nil
	}
	return p.copilotUploads.registerGraphResponse(endpoint, req, resp)
}

func restoreCopilotChunkRequest(req *http.Request, body []byte) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(body)), nil
	}
}

func copilotResumableEvidenceID(requestID, uploadKey string) string {
	digest := sha256.Sum256([]byte(requestID + "\x00" + uploadKey))
	return fmt.Sprintf("%s-copilot-resumable-%x", requestID, digest[:8])
}

func writeCopilotResumableBlock(w http.ResponseWriter, requestID string, reason blockreason.Reason, layer, detail string) {
	writeBlockedError(w, blockInfoFor(reason, layer).WithRequestID(requestID), detail, http.StatusForbidden)
}

func (p *Proxy) inspectCopilotResumableRequest(ctx context.Context, w http.ResponseWriter, req *http.Request, rc copilotResumableRequestContext) (handled, blocked bool) {
	if p.copilotUploads == nil || rc.cfg == nil || rc.scanner == nil || !p.copilotUploads.matchesRequest(rc.endpoint, req) {
		return false, false
	}
	if encoding := strings.TrimSpace(strings.Join(req.Header.Values("Content-Encoding"), ",")); encoding != "" && !strings.EqualFold(encoding, "identity") {
		writeCopilotResumableBlock(w, rc.requestID, blockreason.ParseError, "attachment_upload", "blocked: Copilot upload chunk encoding is not inspectable")
		return true, true
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, aiAttachmentMaxBodyBytes+1))
	if err != nil || len(body) > aiAttachmentMaxBodyBytes {
		writeCopilotResumableBlock(w, rc.requestID, blockreason.ParseError, "attachment_upload", "blocked: Copilot upload chunk could not be read within the inspection bound")
		return true, true
	}
	restoreCopilotChunkRequest(req, body)
	result, err := p.copilotUploads.addChunk(rc.endpoint, req, body)
	if err != nil {
		writeCopilotResumableBlock(w, rc.requestID, blockreason.ParseError, "attachment_upload", "blocked: Copilot upload chunks are incomplete or inconsistent")
		return true, true
	}
	if !result.Matched {
		return false, false
	}
	if result.Duplicate {
		if result.Action == config.ActionBlock {
			writeCopilotResumableBlock(w, rc.requestID, blockreason.DLPMatch, scannerLabelBodyDLP, "blocked: Copilot attachment inspection previously denied this upload")
			return true, true
		}
		return true, false
	}
	if !result.Final || !result.Complete {
		return true, false
	}
	key, _, _ := normalizeCopilotUploadURL(req.URL.String())
	bodyReq := BodyScanRequest{
		AuditMode:                 !rc.cfg.EnforceEnabled(),
		Body:                      bytes.NewReader(result.File),
		Scheme:                    req.URL.Scheme,
		Method:                    req.Method,
		ContentType:               result.ContentType,
		MaxBytes:                  rc.cfg.RequestBodyScanning.MaxBodyBytes,
		Scanner:                   rc.scanner,
		AgentID:                   rc.agent,
		Host:                      req.URL.Hostname(),
		AttachmentHost:            "copilot.cloud.microsoft",
		Path:                      req.URL.Path,
		EntropyRoutePath:          req.URL.EscapedPath(),
		Target:                    key,
		Suppress:                  rc.cfg.Suppress,
		Action:                    rc.cfg.RequestBodyScanning.Action,
		DisablePatterns:           rc.cfg.RequestBodyScanning.DisablePatterns,
		PatternActions:            rc.cfg.RequestBodyScanning.PatternActions,
		AudienceSurface:           "body",
		OnDroppedDLP:              rc.onDropped,
		OnCredentialAudienceAllow: rc.onAudienceAllow,
	}
	applyContentEntropyConfig(&bodyReq, rc.cfg)
	applySigV4CredentialRouteConfig(&bodyReq, rc.cfg)
	if rc.redaction != nil {
		applyBodyScanRedaction(&bodyReq, rc.redaction)
	}
	scanned, bodyResult := scanRequestBody(ctx, bodyReq)
	action := config.ActionAllow
	if !bodyResult.Clean {
		action = bodyResult.Action
		if action == "" {
			action = rc.cfg.RequestBodyScanning.Action
		}
	}
	hardBlock := bodyResult.ScanError != "" || bodyResult.CredentialAudienceReceiptErr != nil || bodyParserFailureOnly(bodyResult, scanned) ||
		shouldHardBlockBodyCriticalDLP(bodyResult, req.URL.Hostname(), rc.cfg) || shouldHardBlockBodyPromptInjection(bodyResult, req.URL.Hostname(), rc.cfg)
	if action == config.ActionBlock && rc.cfg.EnforceEnabled() {
		hardBlock = true
	}
	if hardBlock {
		action = config.ActionBlock
	}
	if err := p.copilotUploads.finishChunk(rc.endpoint, req, action, body); err != nil {
		writeCopilotResumableBlock(w, rc.requestID, blockreason.ParseError, "attachment_upload", "blocked: Copilot upload inspection could not be finalized")
		return true, true
	}
	if p.captureObs != nil {
		endpointOriginal := rc.endpointOriginal
		if endpointOriginal == "" {
			endpointOriginal = rc.endpoint
		}
		p.captureObs.ObserveDLPVerdict(ctx, &capture.DLPVerdictRecord{
			Subsurface:               "dlp_copilot_resumable",
			Transport:                rc.transport,
			SessionID:                rc.endpoint,
			SessionIDOriginal:        endpointOriginal,
			RequestID:                copilotResumableEvidenceID(rc.requestID, key),
			ConfigHash:               rc.cfg.CanonicalPolicyHash(),
			Agent:                    rc.agent,
			Profile:                  rc.profile,
			Provider:                 "Microsoft Copilot",
			ActionClass:              captureHTTPActionClass(req.Method),
			Request:                  capture.CaptureRequest{Method: req.Method, URL: key},
			TransformKind:            capture.TransformJoinedFields,
			ScannerInput:             "",
			RawFindings:              bodyScanToFindings(bodyResult),
			EffectiveAction:          action,
			Outcome:                  captureOutcome(action, bodyResult.Clean),
			RedactionRewritesApplied: redactionRewriteCount(bodyResult.RedactionReport),
		})
	}
	if hardBlock {
		reason := blockreason.DLPMatch
		layer := scannerLabelBodyDLP
		detail := "blocked: Copilot attachment inspection denied the final upload"
		switch {
		case bodyResult.CredentialAudienceReceiptErr != nil:
			reason = blockreason.ReceiptEmissionFailed
			layer = receiptEmissionFailedLayer
		case bodyResult.ScanError != "" || bodyParserFailureOnly(bodyResult, scanned):
			reason = blockreason.ParseError
			layer = "attachment_upload"
			detail = "blocked: Copilot attachment inspection was incomplete"
		case shouldHardBlockBodyPromptInjection(bodyResult, req.URL.Hostname(), rc.cfg):
			reason = blockreason.PromptInjection
			layer = scannerLabelBodyPromptInjection
		}
		writeCopilotResumableBlock(w, rc.requestID, reason, layer, detail)
		return true, true
	}
	return true, false
}
