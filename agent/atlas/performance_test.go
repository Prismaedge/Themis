// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package atlas

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Prismaedge/Atlas/agent/internal/capture"
)

func TestAnalysisEligible(t *testing.T) {
	gemini := Attribution{Provider: "Gemini"}
	unknown := Attribution{Provider: "Unclassified"}
	post := observedRecord{text: "prompt", transport: "http", request: capture.CaptureRequest{Method: http.MethodPost}}
	if !analysisEligible(post, gemini) {
		t.Fatal("POST AI content should be eligible")
	}
	if analysisEligible(post, unknown) {
		t.Fatal("unclassified content should be skipped")
	}
	get := post
	get.request.Method = http.MethodGet
	if analysisEligible(get, gemini) {
		t.Fatal("GET resource should be skipped")
	}
	large := post
	large.text = strings.Repeat("x", 256<<10+1)
	if analysisEligible(large, gemini) {
		t.Fatal("oversized analyzer input should be skipped")
	}
	ws := post
	ws.transport = "websocket"
	ws.request.Method = ""
	if !analysisEligible(ws, gemini) {
		t.Fatal("WebSocket AI content should be eligible")
	}
}
