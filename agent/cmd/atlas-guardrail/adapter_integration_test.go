// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Prismaedge/Atlas/agent/atlas"
)

func TestGuardrailServiceAcceptsFirewallWireContract(t *testing.T) {
	engine, err := atlas.NewEngine(atlas.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	service := &guardrailService{engine: engine}
	server := httptest.NewServer(http.HandlerFunc(service.evaluate))
	defer server.Close()
	analyzer := &atlas.GuardrailAnalyzer{URL: server.URL}
	analysis, err := analyzer.Analyze(context.Background(), atlas.Flow{
		Transport: atlas.TransportMCP, Direction: atlas.DirectionOutbound,
		SessionID: "session-contract", Host: "mcp.example", ToolMethod: "tools/call",
		ServiceName: "records", IdentitySource: "mcp_verified_identity", Text: "redacted",
		EvidenceFindings: []atlas.Finding{{Source: "pipelock", Kind: "secret_or_dlp"}}, PolicyHash: "policy-v1",
	}, atlas.Attribution{Provider: "MCP Service", ServiceName: "records"})
	if err != nil {
		t.Fatalf("Firewall/Guardrail wire contract failed: %v", err)
	}
	if len(analysis.Findings) != 0 || analysis.Intent != nil {
		t.Fatalf("unconfigured shadow evaluation fabricated results: %+v", analysis)
	}
}
