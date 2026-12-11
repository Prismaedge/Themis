// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/audit"
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/metrics"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

// Optional real-HAR regression. The capture remains local and no token, prompt,
// response, or frame bytes are logged by this test.
func TestThemisCopilotSignalRFramesStayObservable(t *testing.T) {
	path := os.Getenv("THEMIS_COPILOT_HAR")
	if path == "" {
		t.Skip("THEMIS_COPILOT_HAR not set")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var capture struct {
		Log struct {
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
				WebSocketMessages []struct {
					Data string `json:"data"`
				} `json:"_webSocketMessages"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &capture); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.Enforce = new(bool)
	cfg.ObserveCore = true
	core := scanner.MustNew(cfg)
	defer core.Close()
	relay := &wsRelay{clientConn: discardConn{}, upstreamConn: discardConn{}, proxy: &Proxy{logger: audit.NewNop(), metrics: metrics.New()}, scanner: core, cfg: cfg, agent: agentAnonymous, clientIP: "127.0.0.1", requestID: "req-signalr-observe", targetURL: "wss://substrate.office.com/m365Copilot/Chathub/session", hostname: "substrate.office.com", path: "/m365Copilot/Chathub/session", maxMsg: 1 << 20, scanText: true}
	coreFindings := 0
	for _, entry := range capture.Log.Entries {
		for _, frame := range entry.WebSocketMessages {
			for _, raw := range splitSignalRFrames(frame.Data) {
				var payload struct {
					Type   int    `json:"type"`
					Target string `json:"target"`
				}
				if json.Unmarshal([]byte(raw), &payload) != nil || (payload.Type != 1 && payload.Type != 4) || (payload.Target != "send" && payload.Target != "chat") {
					continue
				}
				result := core.ScanTextForDLP(t.Context(), raw)
				if containsCoreFloorMatch(result.Matches) {
					coreFindings++
					if !shouldHardBlockCriticalDLP(result.Matches, cfg.EnforceEnabled()) {
						t.Fatal("HAR did not reproduce the legacy WebSocket core block")
					}
					if relay.handleClientTextFindings(audit.NewNop(), result.Matches, nil) {
						t.Fatal("actual Copilot SignalR authentication frame was blocked in observe mode")
					}
				}
				buf, bodyResult := relay.scanClientMessageBodyWithSurface(t.Context(), []byte(raw), "websocket_frame")
				if string(buf) != raw {
					t.Fatalf("Themis altered the Copilot %q payload", payload.Target)
				}
				if relay.handleClientMessageBodyResult(audit.NewNop(), buf, bodyResult) {
					t.Fatalf("full WebSocket inspection blocked target %q: cause=%v action=%q failure_layer=%q dlp=%d injection=%d entropy=%t", payload.Target, blockingBodyFinding(bodyResult, relay.hostname, relay.cfg), bodyResult.Action, bodyFailureLayer(bodyResult, buf), len(bodyResult.DLPMatches), len(bodyResult.InjectionMatches), bodyResult.EntropyFinding != nil)
				}
			}
		}
	}
	t.Logf("checked real Copilot frames with %d core credential findings; no token or message content retained", coreFindings)
}

func splitSignalRFrames(text string) []string {
	var output []string
	start := 0
	for index := 0; index <= len(text); index++ {
		if index != len(text) && text[index] != 0x1e {
			continue
		}
		if index > start {
			output = append(output, text[start:index])
		}
		start = index + 1
	}
	return output
}
