// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ConnectionRecord is the privacy-safe gateway connection contract. URL paths,
// query strings, headers, bodies, prompts, responses and secret matches are not
// part of this contract and must never be added to routine connection logs.
type ConnectionRecord struct {
	Timestamp    time.Time
	EndpointID   string
	RequestID    string
	Provider     string
	Hostname     string
	Transport    Transport
	Direction    Direction
	SessionID    string
	Verdict      Verdict
	Conversation bool
	FindingCount int      `json:"finding_count"`
	FindingRules []string `json:"finding_rules,omitempty"`
}

// GatewayEndpointID recovers the socket-derived endpoint identity used by
// Pipelock capture. It never trusts a caller-supplied X-Forwarded-For header.
func GatewayEndpointID(captureSession string) string {
	parts := strings.Split(captureSession, "|")
	candidate := parts[len(parts)-1]
	if ip := net.ParseIP(candidate); ip != nil {
		return ip.String()
	}
	return ""
}

func gatewayConnection(event Event, captureSession, rawURL string) ConnectionRecord {
	host := ""
	if parsed, err := url.Parse(rawURL); err == nil {
		host = parsed.Hostname()
	}
	rules := make([]string, 0, len(event.Decision.Findings))
	for _, finding := range event.Decision.Findings {
		if finding.RuleID != "" {
			rules = append(rules, finding.RuleID)
		}
	}
	return ConnectionRecord{
		Timestamp: event.OccurredAt, EndpointID: event.EndpointID,
		RequestID: event.Decision.ID, Provider: event.Decision.Attribution.Provider,
		Hostname: host, Transport: event.Decision.Transport,
		Direction: event.Decision.Direction, SessionID: event.Decision.SessionID,
		Verdict:      event.Decision.Verdict,
		Conversation: strings.Contains(event.Decision.Coverage.Note, "Decoded AI chat"),
		FindingCount: len(event.Decision.Findings), FindingRules: rules,
	}
}

// GatewayIngressGuard prevents accidental exposure as a public open proxy.
// Forwarded headers are ignored; only the direct socket peer is authoritative.
func GatewayIngressGuard(r *http.Request) bool {
	address, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		parsed, parseErr := netip.ParseAddr(r.RemoteAddr)
		if parseErr != nil {
			return false
		}
		address = netip.AddrPortFrom(parsed, 0)
	}
	ip := address.Addr().Unmap()
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
