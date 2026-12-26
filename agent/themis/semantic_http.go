// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

func normalizeSemanticAPIStyle(raw string) (string, error) {
	style := strings.ToLower(strings.TrimSpace(raw))
	if style == "" {
		style = "ollama"
	}
	if style != "ollama" && style != "openai" {
		return "", fmt.Errorf("unsupported semantic model API style %q", style)
	}
	return style, nil
}

func semanticChatEndpoint(raw, apiStyle string) (string, error) {
	style, err := normalizeSemanticAPIStyle(apiStyle)
	if err != nil {
		return "", err
	}
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("semantic model endpoint must be a base HTTP(S) URL without credentials, path, or query")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("semantic model endpoint must use HTTP or HTTPS")
	}
	if parsed.Scheme == "http" {
		host := parsed.Hostname()
		ip := net.ParseIP(host)
		if host != "semantic-model" && host != "localhost" && (ip == nil || !ip.IsLoopback() && !ip.IsPrivate()) {
			return "", errors.New("plaintext semantic model endpoints are restricted to the local Docker service or private addresses")
		}
	}
	path := "/api/chat"
	if style == "openai" {
		path = "/v1/chat/completions"
	}
	return strings.TrimRight(strings.TrimSpace(raw), "/") + path, nil
}
