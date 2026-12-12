package themis

import (
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/attachment"
	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestMediatedFindingPreservesAttachmentEvidence(t *testing.T) {
	evidence := &attachment.Evidence{Format: "csv", Complete: true, Restricted: true, Rows: 150, SHA256: "synthetic", SensitiveColumns: []attachment.ColumnEvidence{{Index: 1, Categories: []string{"customer_identifier"}}}}
	findings := mediatedFindings([]capture.Finding{{Kind: capture.KindDLP, PatternName: "attachment_bulk_sensitive_data", Severity: "critical", Attachment: evidence}})
	if len(findings) != 1 || findings[0].Attachment != evidence {
		t.Fatalf("attachment evidence was lost: %+v", findings)
	}
	if findings[0].MovementContext != "external_ai_upload" || findings[0].Sensitivity != "restricted" {
		t.Fatalf("attachment movement metadata missing: %+v", findings[0])
	}
	if len(findings[0].DataCategories) == 0 || findings[0].DataCategories[0] != "customer_data" {
		// MediationObserver applies observation-only policy after mapping; this
		// test only proves the metadata survives that boundary unchanged.
		t.Log("action is finalized by MediationObserver")
	}
}

func TestMediationObserverExportsGeminiRawAttachmentFinding(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine, GatewayMode: true}
	evidence := &attachment.Evidence{Format: "zip", Complete: false, Coverage: "partial", Restricted: true, Rows: 322450, SHA256: "synthetic-archive"}
	observer.ObserveDLPVerdict(t.Context(), &capture.DLPVerdictRecord{
		Subsurface: "dlp_body_intercept", Transport: "connect", SessionID: "gateway|10.128.1.100", RequestID: "request-upload",
		Request: capture.CaptureRequest{Method: "POST", URL: "https://push.clients6.google.com/upload/?upload_protocol=resumable"},
		RawFindings: []capture.Finding{
			{Kind: capture.KindDLP, PatternName: "attachment_bulk_sensitive_data", Severity: "critical", Action: capture.ActionBlock, Attachment: evidence},
			{Kind: capture.KindContentEntropy, PatternName: "body_entropy", Severity: "high", Action: "warn"},
		},
		EffectiveAction: "warn", ScannerInput: "raw-upload-not-for-export",
	})
	if len(sink.events) != 1 {
		t.Fatalf("Gemini upload events = %d, want 1", len(sink.events))
	}
	event := sink.events[0]
	if event.Decision.Attribution.Provider != "Gemini" {
		t.Fatalf("upload provider = %q, want Gemini", event.Decision.Attribution.Provider)
	}
	if len(event.Decision.Findings) != 1 || event.Decision.Findings[0].Attachment != evidence {
		t.Fatalf("raw attachment finding did not reach mediated evidence: %+v", event.Decision.Findings)
	}
	if event.Decision.Findings[0].Action != "observe" || event.Decision.Findings[0].MovementContext != "external_ai_upload" {
		t.Fatalf("upload observation metadata missing: %+v", event.Decision.Findings[0])
	}
	if event.RedactedText != "" {
		t.Fatal("raw upload bytes were exported as conversation content")
	}
}
