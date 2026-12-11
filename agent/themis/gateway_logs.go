// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"sync"
	"time"
)

// GatewayAuditWriter converts Pipelock audit records into a strict telemetry
// allowlist. Raw reasons and errors are classified, never copied: they can
// contain request data or matched secrets.
type GatewayAuditWriter struct {
	Writer io.Writer
	mu     sync.Mutex
}

func (w *GatewayAuditWriter) Write(p []byte) (int, error) {
	var input map[string]any
	if json.Unmarshal(p, &input) != nil {
		return len(p), nil
	}
	scanner := gatewayString(input, "scanner")
	reason := gatewayString(input, "reason")
	// This Pipelock message is emitted for every successfully intercepted
	// tunnel. It is routine coverage, not an anomaly or security warning.
	if scanner == "tls_intercept" && reason == "TLS MITM interception active" {
		return len(p), nil
	}

	output := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "component": "gateway", "source": "pipelock"}
	for _, key := range []string{"event", "level", "action", "outcome", "client_ip", "request_id", "session", "session_id", "transport", "direction", "status", "method", "duration_ms", "bytes", "scanner", "block_class", "display_label", "category"} {
		switch value := input[key].(type) {
		case string:
			if len(value) <= 256 {
				output[key] = value
			}
		case float64, bool:
			output[key] = value
		}
	}
	for _, key := range []string{"url", "target", "resource"} {
		if value, ok := input[key].(string); ok {
			if host := gatewayHostname(value); host != "" {
				output["hostname"] = host
				break
			}
		}
	}
	classifyGatewayRecord(output, input, scanner, reason)
	encoded, err := json.Marshal(output)
	if err != nil {
		return len(p), nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err = w.Writer.Write(append(encoded, '\n'))
	return len(p), err
}

func gatewayString(input map[string]any, key string) string {
	value, _ := input[key].(string)
	return value
}

func gatewayHostname(value string) string {
	if len(value) > 2048 {
		return ""
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Hostname() == "" {
		parsed, err = url.Parse("https://" + value)
	}
	if err != nil {
		return ""
	}
	return parsed.Hostname()
}

func classifyGatewayRecord(output, input map[string]any, scanner, reason string) {
	event := gatewayString(input, "event")
	if scanner == "tls_handshake_error" {
		output["event"] = "tls_handshake_failed"
		output["level"] = "warn"
		output["reason_code"] = "client_tls_handshake_failed"
		return
	}
	if strings.HasPrefix(reason, "hint:") && strings.Contains(reason, "supports WebSocket") {
		output["event"] = "websocket_hint"
		output["level"] = "info"
		output["reason_code"] = "websocket_proxy_available"
		return
	}
	if scanner != "" {
		output["reason_code"] = scanner + "_observation"
	}
	if event != "error" {
		return
	}

	message := strings.ToLower(gatewayString(input, "error"))
	switch {
	case strings.Contains(message, "client tls handshake"):
		output["event"] = "tls_handshake_failed"
		output["level"] = "warn"
		output["reason_code"] = "client_tls_handshake_failed"
	case strings.Contains(message, "eof"), strings.Contains(message, "connection reset"), strings.Contains(message, "broken pipe"), strings.Contains(message, "context canceled"), strings.Contains(message, "client closed"):
		output["event"] = "connection_closed"
		output["level"] = "info"
		output["reason_code"] = "client_disconnect"
	case strings.Contains(message, "x509"), strings.Contains(message, "tls:"):
		output["reason_code"] = "upstream_tls_error"
	case strings.Contains(message, "dial tcp"), strings.Contains(message, "lookup "), strings.Contains(message, "timeout"):
		output["reason_code"] = "upstream_connection_error"
	default:
		output["reason_code"] = "gateway_error"
	}
}
