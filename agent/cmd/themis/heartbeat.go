// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"sort"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

var currentOSUser = func() (string, error) {
	current, err := user.Current()
	if err != nil {
		return "", err
	}
	return current.Username, nil
}

func endpointUser() string {
	if username, err := currentOSUser(); err == nil && strings.TrimSpace(username) != "" {
		return strings.TrimSpace(username)
	}
	domain := strings.TrimSpace(os.Getenv("USERDOMAIN"))
	username := strings.TrimSpace(os.Getenv("USERNAME"))
	if domain != "" && username != "" {
		return domain + `\` + username
	}
	return username
}

func normalizeEndpointIPs(addresses []string) []string {
	seen := make(map[string]bool)
	var normalized []string
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address)
		if err != nil {
			ip = net.ParseIP(address)
		}
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || !ip.IsPrivate() {
			continue
		}
		value := ip.String()
		if !seen[value] {
			seen[value] = true
			normalized = append(normalized, value)
		}
	}
	sort.Strings(normalized)
	return normalized
}

func endpointIPs() []string {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	values := make([]string, 0, len(addresses))
	for _, address := range addresses {
		values = append(values, address.String())
	}
	return normalizeEndpointIPs(values)
}

func endpointCoverage() string {
	return "HTTPS + MCP + WebSocket"
}

func startManagementHeartbeat(ctx context.Context, opts *agentFlags, engine *themis.Engine) {
	if opts.managementURL == "" || opts.gatewayMode {
		return
	}
	hostname, _ := os.Hostname()
	endpointAccount := endpointUser()
	endpointAddresses := endpointIPs()
	endpoint := managementEndpointURL(opts.managementURL, "/api/endpoints/heartbeat")
	client := &http.Client{Timeout: 5 * time.Second}
	coverage := endpointCoverage()
	platform := platformDescription()
	send := func() {
		body, _ := json.Marshal(map[string]any{
			"endpoint_id": hostname, "hostname": hostname, "version": agentVersion,
			"user": endpointAccount, "ip_addresses": endpointAddresses,
			"os": platform, "status": "ok", "last_seen": time.Now().UTC(),
			"policy_hash": engine.PolicyHash(), "coverage": coverage, "numbat": numbatSensorHealth(),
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
