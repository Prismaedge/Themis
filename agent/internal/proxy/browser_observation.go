package proxy

import (
	"bytes"
	"context"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

// ScanBrowserArtifact reuses the request-body inspection pipeline without
// starting another proxy, TLS listener, or scanner. It never enforces delivery.
func ScanBrowserArtifact(ctx context.Context, cfg *config.Config, core *scanner.Scanner, content []byte, contentType, host string) BodyScanResult {
	if cfg == nil || core == nil {
		return BodyScanResult{Clean: false, ScanError: "browser scanner unavailable", Action: config.ActionWarn}
	}
	request := BodyScanRequest{
		AuditMode: true, Body: bytes.NewReader(content), ContentType: contentType,
		MaxBytes: aiAttachmentMaxBodyBytes, Scanner: core, Host: host, AttachmentHost: host,
		Action:                   config.ActionWarn,
		DisablePatterns:          cfg.RequestBodyScanning.DisablePatterns,
		PatternActions:           cfg.RequestBodyScanning.PatternActions,
		ContentEntropyEnabled:    cfg.RequestBodyScanning.ContentEntropyEnabled,
		ContentEntropyAction:     cfg.RequestBodyScanning.ContentEntropyAction,
		ContentEntropyThreshold:  cfg.RequestBodyScanning.ContentEntropyThreshold,
		ContentEntropyMinLength:  cfg.RequestBodyScanning.ContentEntropyMinLength,
		ContentEntropyExclusions: config.ActiveEntropyExclusionHosts(cfg.RequestBodyScanning.ContentEntropyExclusions, time.Now()),
		ContentEntropyWarnRoutes: cfg.RequestBodyScanning.ContentEntropyWarnRoutes,
		SigV4CredentialRoutes:    cfg.RequestBodyScanning.SigV4CredentialRoutes,
	}
	_, result := scanRequestBody(ctx, request)
	result.Action = config.ActionWarn
	return result
}
