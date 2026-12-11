// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func startManagementHeartbeat(ctx context.Context, opts *agentFlags, engine *themis.Engine) {
	if opts.managementURL == "" || opts.gatewayMode {
		return
	}
	hostname, _ := os.Hostname()
	endpoint := managementEndpointURL(opts.managementURL, "/api/endpoints/heartbeat")
	client := &http.Client{Timeout: 5 * time.Second}
	coverage := "HTTP + MCP + WebSocket inspection API"
	if opts.gatewayProxy != "" {
		coverage = "Central gateway: " + opts.gatewayProxy
	}
	send := func() {
		body, _ := json.Marshal(map[string]any{
			"endpoint_id": hostname, "hostname": hostname, "version": agentVersion,
			"os": runtime.GOOS, "status": "ok", "last_seen": time.Now().UTC(),
			"policy_hash": engine.PolicyHash(), "coverage": coverage,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			agentLog.Error("heartbeat_failed", "Unable to create Management heartbeat", map[string]any{"component": "heartbeat"})
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if token := os.Getenv("THEMIS_MANAGEMENT_TOKEN"); token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
			agentLog.Error("heartbeat_failed", "Management heartbeat was not accepted", map[string]any{"component": "heartbeat", "management_host": managementURLHost(opts.managementURL)})
			return
		}
		agentLog.Info("heartbeat_sent", "Management endpoint heartbeat accepted", map[string]any{"component": "heartbeat", "management_host": managementURLHost(opts.managementURL)})
	}
	go func() {
		send()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				send()
			case <-ctx.Done():
				return
			}
		}
	}()
}

func managementEndpointURL(rawURL, endpointPath string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	path := strings.TrimSuffix(parsed.Path, "/")
	path = strings.TrimSuffix(path, "/api/events")
	parsed.Path = path + endpointPath
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func managementURLHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return ""
	}
	return parsed.Host
}
