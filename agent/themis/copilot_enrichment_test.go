// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestCopilotStreamingSnapshotsSkipEnrichment(t *testing.T) {
	messages := decodeCopilotMessages(observedRecord{surface: capture.SurfaceDLP, transport: "websocket", text: `{"type":1,"arguments":[{"messages":[{"text":"partial","author":"bot","messageType":"Chat","messageId":"bot-1","requestId":"turn-1"}],"conversationId":"conversation"}]}`, request: capture.CaptureRequest{URL: "wss://substrate.office.com/m365Copilot/Chathub/session"}})
	if len(messages) != 1 || messages[0].final {
		t.Fatalf("partial response was marked final: %+v", messages)
	}
	completed := decodeCopilotMessages(observedRecord{surface: capture.SurfaceDLP, transport: "websocket", text: copilotTestFrames(), request: capture.CaptureRequest{URL: "wss://substrate.office.com/m365Copilot/Chathub/session"}})
	if len(completed) != 1 || !completed[0].final {
		t.Fatalf("completed response was not marked final: %+v", completed)
	}

	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{Subsurface: "dlp_ws_message", Transport: "websocket", SessionID: "127.0.0.1", RequestID: "turn-1", Request: capture.CaptureRequest{URL: "wss://substrate.office.com/m365Copilot/Chathub/session"}, ScannerInput: `{"type":1,"arguments":[{"messages":[{"text":"partial","author":"bot","messageType":"Chat","messageId":"bot-1","requestId":"turn-1"}],"conversationId":"conversation"}]}`, EffectiveAction: capture.ActionAllow})
	if len(sink.events) != 1 || !sink.events[0].Decision.Coverage.SkipEnrichment {
		t.Fatalf("partial response was not marked for deferred enrichment: %+v", sink.events)
	}
}
