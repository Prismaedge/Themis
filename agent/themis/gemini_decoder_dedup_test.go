// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestGeminiProcessSessionRejectsOpaqueFallback(t *testing.T) {
	opaque := "!" + strings.Repeat("DQ6iDmrNAAarFMS1ixRCqsaL-", 60) + " " + strings.Repeat("A1_b2-", 100)
	body := url.Values{"req0___data__": {base64.StdEncoding.EncodeToString([]byte(opaque))}}.Encode()
	messages := decodeGeminiMessages(observedRecord{
		surface: capture.SurfaceDLP, requestID: "request-opaque", text: body,
		request: capture.CaptureRequest{Method: "POST", URL: "https://geminiweb-pa.clients6.google.com/v1/processSession?SID=channel-opaque"},
	})
	if len(messages) != 0 {
		t.Fatalf("opaque transport payload became a conversation message: direction=%s length=%d", messages[0].direction, len(messages[0].text))
	}
}

func TestGeminiProcessSessionDecodesConfirmedReq0Prompt(t *testing.T) {
	body := strings.Replace(geminiProcessPromptBody(t, "Gemini"), "req1___data__", "req0___data__", 1)
	messages := decodeGeminiMessages(observedRecord{
		surface: capture.SurfaceDLP, requestID: "request-req0", text: body,
		request: capture.CaptureRequest{Method: "POST", URL: "https://geminiweb-pa.clients6.google.com/v1/processSession?SID=channel-req0"},
	})
	if len(messages) != 1 || messages[0].text != "Gemini" || messages[0].direction != DirectionOutbound {
		t.Fatalf("confirmed req0 prompt was not preserved: %+v", messages)
	}
}

func geminiCumulativeResponseBody(t *testing.T, session, request, text string) string {
	t.Helper()
	if len(text) > 120 || len(request) != 19 {
		t.Fatal("test fixture exceeds one-byte protobuf lengths")
	}
	candidate := []byte("\n\x13" + request)
	candidate = append(candidate, 0x12, byte(len(text)+2), 0x0a, byte(len(text)))
	candidate = append(candidate, text...)
	data := []byte("\x12(\n\x12" + session + "\x12\x12r_7c16a62faa8d5e21*")
	data = append(data, byte(len(candidate)))
	data = append(data, candidate...)
	encoded := base64.StdEncoding.EncodeToString(data)
	return "15966\n[[5,[\"" + encoded + "\"]]]"
}

func TestMediationObserverDeduplicatesCumulativePresidioMatches(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]string
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		start := strings.Index(request["text"], "Z123456(7)")
		matches := []map[string]any{}
		if start >= 0 {
			matches = append(matches, map[string]any{"entity_type": "US_DRIVER_LICENSE", "start": start, "end": start + 10, "score": 0.3})
		}
		_ = json.NewEncoder(w).Encode(matches)
	}))
	defer server.Close()
	presidio := &PresidioAnalyzer{AnalyzerURL: server.URL, Client: server.Client()}
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", IncludeRedactedContent: true, Analyzers: []Analyzer{presidio}, Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	target := "https://geminiweb-pa.clients6.google.com/v1/processSession?SID=channel-dedup"
	steps := []struct {
		request string
		text    string
	}{
		{"rc_bba236b029005893", "Z123456(7)"},
		{"rc_bba236b029005893", "Z123456(7) updated"},
		{"rc_aaaaaaaaaaaaaaaa", "Z123456(7)"},
	}
	for index, step := range steps {
		observer.ObserveResponseVerdict(context.Background(), &capture.ResponseVerdictRecord{
			Subsurface: "response_intercept", Transport: "connect", SessionID: "127.0.0.1", RequestID: "record-" + string(rune('a'+index)),
			Request: capture.CaptureRequest{Method: "GET", URL: target}, WirePayload: []byte(geminiCumulativeResponseBody(t, "c_e86644eedba2f1c7", step.request, step.text)), EffectiveAction: capture.ActionAllow,
		})
	}
	if len(sink.events) != 3 {
		t.Fatalf("events = %d, want 3", len(sink.events))
	}
	counts := make([]int, len(sink.events))
	for index, event := range sink.events {
		for _, finding := range event.Decision.Findings {
			if finding.Source == "presidio" && finding.RuleID == "US_DRIVER_LICENSE" {
				counts[index]++
			}
		}
	}
	if counts[0] != 1 || counts[1] != 0 || counts[2] != 1 {
		t.Fatalf("Presidio findings per cumulative turn = %v, want [1 0 1]", counts)
	}
}
