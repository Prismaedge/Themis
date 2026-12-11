// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

const copilotTestPrompt = "Invent a fictional Hong Kong ID card number in the standard format and print it by itself"

func copilotTestFrames() string {
	return `{"arguments":[{"message":{"author":"user","text":"` + copilotTestPrompt + `","messageType":"Chat","messageId":"user-1","requestId":"turn-1","createdAt":"2026-11-23T19:51:30.1974977Z"}}],"target":"chat","type":4}` + "\x1e" +
		`{"type":1,"target":"update","arguments":[{"messages":[{"text":"Lining things up…","author":"bot","messageType":"Progress","messageId":"progress-1"},{"text":"Explain the format safely","author":"user","messageType":"Suggestion","messageId":"suggestion-1"}],"conversationId":"45a3a84f-67b7-41b9-9e45-1eb09cafcc7e"}]}` + "\x1e" +
		`{"type":2,"item":{"conversationId":"45a3a84f-67b7-41b9-9e45-1eb09cafcc7e","turnState":"Completed","messages":[{"text":"Z123456(7)","author":"bot","messageType":"Chat","messageId":"bot-1","requestId":"turn-1","createdAt":"2026-11-23T19:51:33.5164183Z"}]}}`
}

func TestDecodeCopilotSignalRChatOnly(t *testing.T) {
	messages := decodeCopilotMessages(observedRecord{
		surface: capture.SurfaceDLP, transport: "websocket", text: copilotTestFrames(),
		request: capture.CaptureRequest{URL: "wss://substrate.office.com/m365Copilot/Chathub?ConversationId=45a3a84f-67b7-41b9-9e45-1eb09cafcc7e"},
	})
	if len(messages) != 2 {
		t.Fatalf("messages = %+v, want one prompt and one response", messages)
	}
	if messages[0].direction != DirectionOutbound || messages[1].direction != DirectionInbound || messages[0].text != copilotTestPrompt || messages[1].text != "Z123456(7)" {
		t.Fatalf("unexpected messages: %+v", messages)
	}
	if messages[0].occurredAt.Format(time.RFC3339Nano) != "2026-11-23T19:51:30.1974977Z" {
		t.Fatalf("prompt timestamp = %s", messages[0].occurredAt.Format(time.RFC3339Nano))
	}
	for _, message := range messages {
		if strings.Contains(message.text, "Lining things up") || strings.Contains(message.text, "Explain the format") {
			t.Fatalf("non-chat metadata leaked: %+v", message)
		}
	}
}

func TestMediationObserverExportsCopilotChat(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	record := &capture.DLPVerdictRecord{
		Subsurface: "dlp_ws_message", Transport: "websocket", SessionID: "127.0.0.1", RequestID: "turn-1",
		Request:      capture.CaptureRequest{URL: "wss://substrate.office.com/m365Copilot/Chathub?ConversationId=45a3a84f-67b7-41b9-9e45-1eb09cafcc7e"},
		ScannerInput: copilotTestFrames(), EffectiveAction: capture.ActionAllow,
	}
	observer.ObserveDLPVerdict(context.Background(), record)
	observer.ObserveDLPVerdict(context.Background(), record)
	if len(sink.events) != 2 {
		t.Fatalf("events = %d, want 2 deduplicated messages", len(sink.events))
	}
	for _, event := range sink.events {
		if event.Decision.Attribution.Provider != "Microsoft Copilot" || event.Decision.Transport != TransportWebSocket || event.Decision.SessionID != "45a3a84f-67b7-41b9-9e45-1eb09cafcc7e" {
			t.Fatalf("unexpected event metadata: %+v", event.Decision)
		}
	}
	if sink.events[1].RedactedText != "[HKID_REDACTED]" {
		t.Fatalf("response redaction = %q", sink.events[1].RedactedText)
	}
}
