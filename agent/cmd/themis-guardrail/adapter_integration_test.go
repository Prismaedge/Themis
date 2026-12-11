// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestGuardrailServiceAcceptsFirewallWireContract(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	service := &guardrailService{engine: engine}
	server := httptest.NewServer(http.HandlerFunc(service.evaluate))
	defer server.Close()
	analyzer := &themis.GuardrailAnalyzer{URL: server.URL}
	analysis, err := analyzer.Analyze(context.Background(), themis.Flow{
		Transport: themis.TransportMCP, Direction: themis.DirectionOutbound,
		SessionID: "session-contract", Host: "mcp.example", ToolMethod: "tools/call",
		ServiceName: "records", IdentitySource: "mcp_verified_identity", Text: "redacted",
		EvidenceFindings: []themis.Finding{{Source: "pipelock", Kind: "secret_or_dlp"}}, PolicyHash: "policy-v1",
	}, themis.Attribution{Provider: "MCP Service", ServiceName: "records"})
	if err != nil {
		t.Fatalf("Firewall/Guardrail wire contract failed: %v", err)
	}
	if len(analysis.Findings) != 0 || analysis.Intent != nil {
		t.Fatalf("unconfigured shadow evaluation fabricated results: %+v", analysis)
	}
}
