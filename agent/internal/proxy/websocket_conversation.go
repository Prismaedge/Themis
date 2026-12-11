// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"

	"github.com/Prismaedge/Themis/agent/internal/audit"
	"github.com/Prismaedge/Themis/agent/internal/capture"
	"github.com/Prismaedge/Themis/agent/internal/config"
)

// observeWSConversationFrame bridges completed relay messages into Themis's
// existing decoder and redaction boundary. It does not write raw content to the
// Pipelock audit log; the observer discards non-chat telemetry.
func (r *wsRelay) observeWSConversationFrame(ctx context.Context, direction string, msg []byte) {
	if r.proxy == nil || r.proxy.captureObs == nil || len(msg) == 0 {
		return
	}
	subsurface := "dlp_ws_message"
	if direction == audit.DirectionServerToClient {
		subsurface = "dlp_ws_response"
	}
	r.proxy.captureObs.ObserveDLPVerdict(ctx, &capture.DLPVerdictRecord{
		Subsurface: subsurface, Transport: TransportWS,
		SessionID:         captureSessionKey(r.agent, r.clientIP),
		SessionIDOriginal: captureSessionKeyOriginal(r.agent, r.clientIP),
		RequestID:         r.requestID,
		Request:           capture.CaptureRequest{Method: "WS", URL: r.targetURL},
		TransformKind:     capture.TransformWebSocketFrame,
		ScannerInput:      string(msg),
		EffectiveAction:   config.ActionAllow,
		Outcome:           captureOutcome(config.ActionAllow, true),
	})
}
