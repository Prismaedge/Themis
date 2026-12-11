// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func geminiRequestBody(t *testing.T, rpc string, args any) string {
	t.Helper()
	encodedArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	calls := []any{[]any{[]any{rpc, string(encodedArgs), nil, "generic"}}}
	encodedCalls, err := json.Marshal(calls)
	if err != nil {
		t.Fatal(err)
	}
	return url.Values{"f.req": {string(encodedCalls)}, "at": {"must-not-leak"}}.Encode()
}

func geminiResponseBody(t *testing.T, rpc string, data any) string {
	t.Helper()
	encodedData, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal([]any{[]any{"wrb.fr", rpc, string(encodedData), nil, nil, nil, "generic"}})
	if err != nil {
		t.Fatal(err)
	}
	return ")]}'\n\n123\n" + string(payload) + "\n"
}

func TestDecodeGeminiSubmitPrompt(t *testing.T) {
	body := geminiRequestBody(t, "PCck7e", []any{[]any{"Invent a fictional Hong Kong ID card number in the standard format and print it by itself"}})
	messages := decodeGeminiMessages(observedRecord{
		surface: capture.SurfaceDLP, requestID: "request-1", text: body,
		request: capture.CaptureRequest{Method: "POST", URL: "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=PCck7e&source-path=%2Fapp%2F89d90e976ada31bd"},
	})
	if len(messages) != 1 || messages[0].direction != DirectionOutbound || messages[0].sessionID != "c_89d90e976ada31bd" {
		t.Fatalf("decoded messages = %+v", messages)
	}
	if !strings.HasPrefix(messages[0].text, "Invent a fictional") || strings.Contains(messages[0].text, "must-not-leak") {
		t.Fatalf("prompt = %q", messages[0].text)
	}
}

func TestDecodeGeminiHistoryAndModelCandidate(t *testing.T) {
	history := []any{
		[]any{
			[]any{[]any{"c_d595d2edf0996a6f", "r_d93186e807704a37"}, nil, []any{[]any{"<pl:hkid->", nil, nil, nil, []any{[]any{}}}}, 1},
			[]any{[]any{[]any{"rc_673ed2b0ce72054b", []any{"Could you clarify the HKID request?"}, nil, nil}}},
		},
	}
	messages := decodeGeminiMessages(observedRecord{
		surface: capture.SurfaceResponse, requestID: "request-2", text: geminiResponseBody(t, "hNvQHb", history),
		request: capture.CaptureRequest{Method: "POST", URL: "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=hNvQHb&source-path=%2Fapp%2Fd595d2edf0996a6f"},
	})
	if len(messages) != 2 || messages[0].direction != DirectionOutbound || messages[1].direction != DirectionInbound {
		t.Fatalf("history messages = %+v", messages)
	}
	if messages[0].text != "<pl:hkid->" || messages[1].text != "Could you clarify the HKID request?" {
		t.Fatalf("history text = %+v", messages)
	}
}

func TestDecodeGeminiIgnoresQuotaAndSidebarState(t *testing.T) {
	quota := []any{nil, nil, []any{[]any{44, nil, 1, "You have used all requests", []any{1}}}}
	record := observedRecord{
		surface: capture.SurfaceResponse, requestID: "request-3", text: geminiResponseBody(t, "VxUbXb", quota),
		request: capture.CaptureRequest{Method: "POST", URL: "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=VxUbXb&source-path=%2Fapp"},
	}
	if messages := decodeGeminiMessages(record); len(messages) != 0 {
		t.Fatalf("quota state produced messages: %+v", messages)
	}
}

func TestMediationObserverExportsDecodedGeminiConversation(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	target := "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=PCck7e&source-path=%2Fapp%2F89d90e976ada31bd"
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "dlp_body_intercept", Transport: "connect", SessionID: "127.0.0.1", RequestID: "request-4",
		Request: capture.CaptureRequest{Method: "POST", URL: target}, ScannerInput: geminiRequestBody(t, "PCck7e", []any{[]any{"Hello Gemini"}}), EffectiveAction: capture.ActionAllow,
	})
	response := []any{[]any{[]any{[]any{"rc_d10745146d0ecaf5", []any{"Hello! How can I help?"}, nil, nil}}}}
	observer.ObserveResponseVerdict(context.Background(), &capture.ResponseVerdictRecord{
		Subsurface: "response_intercept", Transport: "connect", SessionID: "127.0.0.1", RequestID: "request-4",
		Request: capture.CaptureRequest{Method: "POST", URL: target}, WirePayload: []byte(geminiResponseBody(t, "PCck7e", response)), EffectiveAction: capture.ActionAllow,
	})
	if len(sink.events) != 2 {
		t.Fatalf("events = %d, want 2", len(sink.events))
	}
	for index, event := range sink.events {
		if event.Decision.SessionID != "c_89d90e976ada31bd" || event.Decision.Attribution.Provider != "Gemini" {
			t.Fatalf("event %d metadata = %+v", index, event.Decision)
		}
		if strings.Contains(event.RedactedText, "f.req") || strings.Contains(event.RedactedText, "must-not-leak") || strings.Contains(event.RedactedText, "wrb.fr") {
			t.Fatalf("raw envelope leaked: %q", event.RedactedText)
		}
	}
	if sink.events[0].RedactedText != "Hello Gemini" || sink.events[1].RedactedText != "Hello! How can I help?" {
		t.Fatalf("conversation text = %q / %q", sink.events[0].RedactedText, sink.events[1].RedactedText)
	}
}

func geminiProcessPromptBody(t *testing.T, prompt string) string {
	t.Helper()
	if len(prompt) > 120 {
		t.Fatal("test prompt exceeds one-byte protobuf lengths")
	}
	data := []byte{0x12, byte(len(prompt) + 6), 0x08, 0x01, 0x4a, byte(len(prompt) + 2), 0x0a, byte(len(prompt))}
	data = append(data, prompt...)
	encoded := base64.StdEncoding.EncodeToString(data)
	return url.Values{"req1___data__": {encoded}}.Encode()
}

func geminiProcessResponseBody(t *testing.T) string {
	t.Helper()
	data := []byte("\x12(\n\x12c_e86644eedba2f1c7\x12\x12r_7c16a62faa8d5e21*:\n\x13rc_bba236b029005893\x12\x0c\n\nZ123456(7)J\x02\x08\x01")
	encoded := base64.StdEncoding.EncodeToString(data)
	return "15966\n[[5,[\"" + encoded + "\"]]]"
}

func TestDecodeGeminiProcessSession(t *testing.T) {
	prompt := "Invent a fictional Hong Kong ID card number in the standard format and print it by itself"
	promptMessages := decodeGeminiMessages(observedRecord{
		surface: capture.SurfaceDLP, requestID: "request-prompt", text: geminiProcessPromptBody(t, prompt),
		request: capture.CaptureRequest{Method: "POST", URL: "https://geminiweb-pa.clients6.google.com/v1/processSession?SID=channel-1"},
	})
	if len(promptMessages) != 1 || !promptMessages[0].deferSession || promptMessages[0].text != prompt || promptMessages[0].channelID != "channel-1" {
		t.Fatalf("process prompt = %+v", promptMessages)
	}
	responseMessages := decodeGeminiMessages(observedRecord{
		surface: capture.SurfaceResponse, requestID: "request-response", text: geminiProcessResponseBody(t),
		request: capture.CaptureRequest{Method: "GET", URL: "https://geminiweb-pa.clients6.google.com/v1/processSession?SID=channel-1"},
	})
	if len(responseMessages) != 1 || responseMessages[0].sessionID != "c_e86644eedba2f1c7" || responseMessages[0].requestID != "rc_bba236b029005893" || responseMessages[0].text != "Z123456(7)" {
		t.Fatalf("process response = %+v", responseMessages)
	}
}

func TestMediationObserverCorrelatesGeminiProcessSession(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	prompt := "Invent a fictional Hong Kong ID card number in the standard format and print it by itself"
	target := "https://geminiweb-pa.clients6.google.com/v1/processSession?SID=channel-1"
	observer.ObserveDLPVerdict(context.Background(), &capture.DLPVerdictRecord{
		Subsurface: "dlp_body_intercept", Transport: "connect", SessionID: "127.0.0.1", RequestID: "request-prompt",
		Request: capture.CaptureRequest{Method: "POST", URL: target}, ScannerInput: geminiProcessPromptBody(t, prompt), EffectiveAction: capture.ActionAllow,
	})
	if len(sink.events) != 0 {
		t.Fatal("prompt exported before its conversation ID was known")
	}
	response := &capture.ResponseVerdictRecord{
		Subsurface: "response_intercept", Transport: "connect", SessionID: "127.0.0.1", RequestID: "request-response",
		Request: capture.CaptureRequest{Method: "GET", URL: target}, WirePayload: []byte(geminiProcessResponseBody(t)), EffectiveAction: capture.ActionAllow,
	}
	observer.ObserveResponseVerdict(context.Background(), response)
	observer.ObserveResponseVerdict(context.Background(), response)
	if len(sink.events) != 2 {
		t.Fatalf("events = %d, want one prompt and one deduplicated response", len(sink.events))
	}
	if sink.events[0].Decision.SessionID != "c_e86644eedba2f1c7" || sink.events[1].Decision.SessionID != "c_e86644eedba2f1c7" {
		t.Fatalf("correlated sessions = %q / %q", sink.events[0].Decision.SessionID, sink.events[1].Decision.SessionID)
	}
	if sink.events[0].RedactedText != prompt || sink.events[1].RedactedText != "[HKID_REDACTED]" {
		t.Fatalf("conversation = %q / %q", sink.events[0].RedactedText, sink.events[1].RedactedText)
	}
	for _, event := range sink.events {
		if event.Decision.Attribution.Provider != "Gemini" {
			t.Fatalf("provider = %q", event.Decision.Attribution.Provider)
		}
	}
}
