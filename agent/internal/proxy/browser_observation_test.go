package proxy

import (
	"context"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestScanBrowserArtifactUsesExistingScanner(t *testing.T) {
	cfg := config.Defaults()
	cfg.Internal = nil
	core := scanner.MustNew(cfg)
	defer core.Close()
	csv := []byte("customer_id,email,hkid\n1,user@example.com,A123456(3)\n")
	result := ScanBrowserArtifact(context.Background(), cfg, core, csv, "text/csv", "gemini.google.com")
	if result.Attachment == nil || !result.Attachment.Complete || result.Attachment.SHA256 == "" {
		t.Fatalf("attachment=%+v", result.Attachment)
	}
	foundHKID := false
	for _, match := range result.DLPMatches {
		if match.PatternName == "Hong Kong Identity Card" {
			foundHKID = true
			break
		}
	}
	if !foundHKID {
		t.Fatalf("validated HKID was not detected by local browser-artifact Pipelock scan: %+v", result.DLPMatches)
	}
	if len(result.Attachment.SensitiveColumns) == 0 {
		t.Fatal("structured HKID evidence was not retained")
	}
	validatedColumn := false
	for _, column := range result.Attachment.SensitiveColumns {
		if column.PatternMatches["hkid_shape"] == 1 {
			validatedColumn = true
			break
		}
	}
	if !validatedColumn {
		t.Fatalf("checksum-validated CSV evidence missing: %+v", result.Attachment.SensitiveColumns)
	}
	if result.Action != config.ActionWarn {
		t.Fatalf("action=%q", result.Action)
	}
}
