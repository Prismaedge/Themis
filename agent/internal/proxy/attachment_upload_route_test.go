package proxy

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestGeminiResumableZIPProducesAttachmentFinding(t *testing.T) {
	data, err := os.ReadFile("C:/Users/tsupport/Documents/kimi/tasks/2026-11-20/01-12-26-5b132b19/verification/themis-synthetic-upload-test-pack.zip")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Internal = nil
	core := scanner.MustNew(cfg)
	defer core.Close()
	returned, result := scanRequestBody(context.Background(), BodyScanRequest{
		Body: bytes.NewReader(data), Scanner: core, MaxBytes: 5 * 1024 * 1024,
		ContentType: "application/x-www-form-urlencoded;charset=utf-8", Host: "push.clients6.google.com", Action: config.ActionWarn, AuditMode: true,
	})
	if returned == nil {
		t.Fatalf("shadow upload body was withheld: reason=%q scan_error=%q action=%q incomplete=%q", result.Reason, result.ScanError, result.Action, result.FileInspectionIncomplete)
	}
	if result.Attachment == nil || result.Attachment.Format != "zip" || !result.Attachment.Restricted || result.Attachment.Rows < 150 {
		t.Fatalf("Gemini resumable ZIP evidence missing: %+v", result.Attachment)
	}
	findings := bodyScanToFindings(result)
	found := false
	for _, finding := range findings {
		found = found || finding.Attachment != nil
	}
	if !found {
		t.Fatal("Gemini upload did not produce an attachment finding")
	}
}
