// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/attachment"
	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestResumableAttributionUsesTrustedCopilotProducerHint(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine, GatewayMode: true}
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "dlp_copilot_resumable", Transport: "connect", SessionID: "10.128.1.194", RequestID: "req-upload",
		Provider: "Microsoft Copilot",
		Request:  capture.CaptureRequest{Method: "PUT", URL: "https://tenant-my.sharepoint.com/personal/example/_api/v2.0/drive/items/ABC/uploadSession"},
		RawFindings: []capture.Finding{{
			Kind: capture.KindDLP, PatternName: "attachment_bulk_sensitive_data", Severity: "critical", Action: "warn",
			Attachment: &attachment.Evidence{Format: "csv", Complete: true, Coverage: "full", Rows: 150, Restricted: true, SHA256: "synthetic"},
		}},
		EffectiveAction: "warn", ScannerInput: "",
	})
	if len(sink.events) != 1 {
		t.Fatalf("events = %d, want 1", len(sink.events))
	}
	event := sink.events[0]
	if event.Decision.Attribution.Provider != "Microsoft Copilot" || event.EndpointID != "10.128.1.194" {
		t.Fatalf("unexpected attribution: %+v", event.Decision.Attribution)
	}
	if event.RedactedText != "" {
		t.Fatal("raw attachment content entered evidence")
	}
	if len(event.Decision.Findings) != 1 || event.Decision.Findings[0].Attachment == nil || event.Decision.Findings[0].Attachment.Rows != 150 {
		t.Fatalf("attachment evidence missing: %+v", event.Decision.Findings)
	}
	serialized := event.Decision.Attribution.Evidence + event.Decision.Host + event.RedactedText
	if strings.Contains(serialized, "signed=") {
		t.Fatal("signed upload query escaped into evidence")
	}
}

func TestResumableAttributionDoesNotCollideWithHeaderObservationIdentity(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine, GatewayMode: true}
	requestURL := "https://tenant-my.sharepoint.com/personal/example/_api/v2.0/drive/items/ABC/uploadSession"
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "dlp_header_intercept", Transport: "connect", SessionID: "10.128.1.194", RequestID: "req-shared-tunnel",
		Request:         capture.CaptureRequest{Method: "PUT", URL: requestURL},
		RawFindings:     []capture.Finding{{Kind: capture.KindDLP, PatternName: "JWT Token", Severity: "high", Action: "warn"}},
		EffectiveAction: "warn", ScannerInput: "",
	})
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "dlp_copilot_resumable", Transport: "connect", SessionID: "10.128.1.194", RequestID: "req-shared-tunnel",
		Provider: "Microsoft Copilot", Request: capture.CaptureRequest{Method: "PUT", URL: requestURL},
		RawFindings: []capture.Finding{{
			Kind: capture.KindDLP, PatternName: "attachment_bulk_sensitive_data", Severity: "critical", Action: "warn",
			Attachment: &attachment.Evidence{Format: "csv", Complete: true, Coverage: "full", Rows: 150, Restricted: true, SHA256: "synthetic"},
		}},
		EffectiveAction: "warn", ScannerInput: "",
	})
	if len(sink.events) != 2 {
		t.Fatalf("header observation hid resumable attachment evidence: events=%d", len(sink.events))
	}
	if sink.events[1].Decision.Attribution.Provider != "Microsoft Copilot" || len(sink.events[1].Decision.Findings) != 1 || sink.events[1].Decision.Findings[0].Attachment == nil {
		t.Fatalf("resumable evidence missing after shared tunnel observation: %+v", sink.events[1])
	}
}
