// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

func TestAnalysisEligible(t *testing.T) {
	gemini := Attribution{Provider: "Gemini"}
	unknown := Attribution{Provider: "Unclassified"}
	post := observedRecord{text: "prompt", transport: "http", request: capture.CaptureRequest{Method: http.MethodPost}}
	if analysisEligible(post, gemini) {
		t.Fatal("ordinary POST telemetry should not trigger external analyzers")
	}
	post.findings = []capture.Finding{{Kind: capture.KindDLP}}
	if !analysisEligible(post, gemini) {
		t.Fatal("security findings should be eligible")
	}
	if analysisEligible(post, unknown) {
		t.Fatal("unclassified content should be skipped")
	}
	large := post
	large.text = strings.Repeat("x", 256<<10+1)
	if analysisEligible(large, gemini) {
		t.Fatal("oversized analyzer input should be skipped")
	}
	mcp := post
	mcp.transport = "mcp"
	if !analysisEligible(mcp, gemini) {
		t.Fatal("MCP content should be eligible")
	}
}

func TestMediationObserverDropsEmptyUnclassifiedEvents(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Sinks: []EvidenceSink{sink}})
	observer := &MediationObserver{Engine: engine}
	observer.ObserveResponseVerdict(context.Background(), &capture.ResponseVerdictRecord{
		Subsurface: "response_intercept", RequestID: "ordinary-script",
		Request: capture.CaptureRequest{Method: http.MethodGet, URL: "https://cdn.example.com/app.js"},
	})
	if len(sink.events) != 0 {
		t.Fatalf("ordinary unclassified event was exported: %+v", sink.events)
	}
}
