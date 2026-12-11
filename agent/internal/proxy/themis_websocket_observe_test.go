// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/audit"
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/metrics"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestThemisObserveCoreReleasesWebSocketCredentialFinding(t *testing.T) {
	cfg := config.Defaults()
	cfg.Enforce = new(bool)
	cfg.ObserveCore = true
	matches := []scanner.TextDLPMatch{{PatternName: "GitHub Token", Severity: config.SeverityCritical}}
	if shouldHardBlockWebSocketDLP(matches, cfg) {
		t.Fatal("ObserveCore did not release a completed WebSocket credential finding")
	}
	if !shouldHardBlockWebSocketDLP(matches, &config.Config{}) {
		t.Fatal("legacy core floor was not retained without ObserveCore")
	}

	relay := &wsRelay{
		clientConn: discardConn{}, upstreamConn: discardConn{},
		proxy: &Proxy{logger: audit.NewNop(), metrics: metrics.New()}, cfg: cfg,
		agent: agentAnonymous, clientIP: "127.0.0.1", requestID: "req-copilot-observe",
		targetURL: "wss://substrate.office.com/m365Copilot/Chathub/session",
	}
	if relay.handleClientTextFindings(audit.NewNop(), matches, nil) {
		t.Fatal("Copilot SignalR credential-shaped frame was blocked in observe mode")
	}
}

func TestThemisObserveCoreKeepsWebSocketInspectionLimitFailClosed(t *testing.T) {
	cfg := config.Defaults()
	cfg.Enforce = new(bool)
	cfg.ObserveCore = true
	matches := []scanner.TextDLPMatch{{PatternName: scanner.UninspectableJSONNumberPattern}}
	if !shouldHardBlockWebSocketDLP(matches, cfg) {
		t.Fatal("incomplete WebSocket inspection was released in observe mode")
	}
}
