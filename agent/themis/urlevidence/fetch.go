// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

// Package urlevidence acquires bounded static evidence from public destinations
// without browser execution, endpoint credentials, or ambient proxy identity.
package urlevidence

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"
)

const (
	maxHTMLBytes = 1 << 20
	// Keep language-dependent token expansion and the classification prompt within
	// the production model's 4096-token context, including output-token headroom.
	maxTextBytes = 2 << 10
	minHTMLLimit = 256 << 10
	maxHTMLLimit = 2 << 20
)

type Evidence struct {
	FinalURL          string `json:"final_url"`
	FetchStatus       string `json:"fetch_status"`
	Title             string `json:"title"`
	Language          string `json:"language"`
	Text              string `json:"text,omitempty"`
	Truncated         bool   `json:"truncated"`
	SHA256            string `json:"evidence_content_sha256"`
	ExtractionVersion string `json:"extraction_version"`
}

var prohibitedNetworks = func() []*net.IPNet {
	values := []string{
		"100.64.0.0/10", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
		"240.0.0.0/4", "2001:db8::/32",
	}
	result := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		_, network, _ := net.ParseCIDR(value)
		result = append(result, network)
	}
	return result
}()

func publicIP(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, network := range prohibitedNetworks {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func validateDestination(raw string, allowLoopback bool) (*url.URL, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return nil, fmt.Errorf("blocked_destination")
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("blocked_destination")
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "localhost" || !strings.Contains(host, ".") && net.ParseIP(host) == nil || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") || strings.HasSuffix(host, ".home") || strings.HasSuffix(host, ".lan") {
		return nil, fmt.Errorf("blocked_destination")
	}
	if ip := net.ParseIP(host); ip != nil {
		if allowLoopback && ip.IsLoopback() {
			return parsed, nil
		}
		if !publicIP(ip) {
			return nil, fmt.Errorf("blocked_destination")
		}
	}
	return parsed, nil
}

func publicAddresses(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if !publicIP(ip) {
			return nil, fmt.Errorf("blocked_destination")
		}
		return []net.IP{ip}, nil
	}
	resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(resolved) == 0 {
		return nil, fmt.Errorf("fetch_failed")
	}
	result := make([]net.IP, 0, len(resolved))
	for _, candidate := range resolved {
		if !publicIP(candidate.IP) {
			return nil, fmt.Errorf("blocked_destination")
		}
		result = append(result, candidate.IP)
	}
	return result, nil
}

func normalizeHTMLLimit(value int) (int, error) {
	if value == 0 {
		return maxHTMLBytes, nil
	}
	if value < minHTMLLimit || value > maxHTMLLimit {
		return 0, fmt.Errorf("invalid HTML limit")
	}
	return value, nil
}

func Fetch(ctx context.Context, rawURL string) (Evidence, error) {
	return FetchWithLimit(ctx, rawURL, maxHTMLBytes)
}

func FetchWithLimit(ctx context.Context, rawURL string, maximum int) (Evidence, error) {
	limit, err := normalizeHTMLLimit(maximum)
	if err != nil {
		return Evidence{}, err
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: -1}
	transport := &http.Transport{
		Proxy: nil, DisableCompression: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second, ExpectContinueTimeout: time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("blocked_destination")
			}
			addresses, err := publicAddresses(ctx, strings.ToLower(host))
			if err != nil {
				return nil, err
			}
			for _, ip := range addresses {
				connection, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
				if err == nil {
					return connection, nil
				}
			}
			return nil, fmt.Errorf("fetch_failed")
		},
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	return fetchWithClientLimit(ctx, rawURL, client, false, limit)
}

func fetchWithClient(ctx context.Context, rawURL string, base *http.Client, allowLoopback bool) (Evidence, error) {
	return fetchWithClientLimit(ctx, rawURL, base, allowLoopback, maxHTMLBytes)
}

func fetchWithClientLimit(ctx context.Context, rawURL string, base *http.Client, allowLoopback bool, maximum int) (Evidence, error) {
	limit, err := normalizeHTMLLimit(maximum)
	if err != nil {
		return Evidence{}, err
	}
	if _, err := validateDestination(rawURL, allowLoopback); err != nil {
		return Evidence{}, err
	}
	client := *base
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return fmt.Errorf("fetch_failed")
		}
		if _, err := validateDestination(request.URL.String(), allowLoopback); err != nil {
			return err
		}
		request.Header.Del("Authorization")
		request.Header.Del("Cookie")
		request.Header.Del("Referer")
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Evidence{}, fmt.Errorf("blocked_destination")
	}
	request.Header.Set("Accept", "text/html,text/plain;q=0.8")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("User-Agent", "Themis-URLEvidence/1.0")
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return Evidence{}, fmt.Errorf("timeout")
		}
		return Evidence{}, fmt.Errorf("fetch_failed")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusForbidden {
		return Evidence{}, fmt.Errorf("fetch_forbidden")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return Evidence{}, fmt.Errorf("fetch_failed")
	}
	if encoding := strings.ToLower(strings.TrimSpace(response.Header.Get("Content-Encoding"))); encoding != "" && encoding != "identity" {
		return Evidence{}, fmt.Errorf("unsupported_content")
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "text/html" && mediaType != "text/plain" {
		return Evidence{}, fmt.Errorf("unsupported_content")
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil {
		return Evidence{}, fmt.Errorf("fetch_failed")
	}
	if len(content) > limit {
		return Evidence{}, fmt.Errorf("too_large")
	}
	if !utf8.Valid(content) {
		return Evidence{}, fmt.Errorf("unsupported_content")
	}
	title, language, text := "", "", ""
	if mediaType == "text/html" {
		title, language, text, err = extractHTML(content)
	} else {
		text = strings.Join(strings.Fields(string(content)), " ")
	}
	if err != nil {
		return Evidence{}, fmt.Errorf("unsupported_content")
	}
	text, truncated := boundedUTF8(text, maxTextBytes)
	title, _ = boundedUTF8(title, 512)
	language, _ = boundedUTF8(strings.ToLower(language), 16)
	digest := sha256.Sum256([]byte(text))
	final := *response.Request.URL
	final.User = nil
	final.RawQuery = ""
	final.Fragment = ""
	return Evidence{
		FinalURL: final.String(), FetchStatus: "success", Title: title, Language: language, Text: text,
		Truncated: truncated, SHA256: hex.EncodeToString(digest[:]), ExtractionVersion: "static-html-v1",
	}, nil
}

func extractHTML(content []byte) (string, string, string, error) {
	document, err := html.Parse(strings.NewReader(string(content)))
	if err != nil {
		return "", "", "", err
	}
	var titleParts, textParts []string
	language := ""
	var walk func(*html.Node, bool)
	walk = func(node *html.Node, inTitle bool) {
		if node.Type == html.ElementNode {
			switch node.Data {
			case "script", "style", "template", "noscript", "svg", "canvas", "iframe", "object", "embed":
				return
			}
			for _, attribute := range node.Attr {
				if attribute.Key == "hidden" {
					return
				}
				if node.Data == "html" && attribute.Key == "lang" && language == "" {
					language = attribute.Val
				}
			}
			inTitle = node.Data == "title"
			if node.Data == "meta" {
				var name, value string
				for _, attribute := range node.Attr {
					if attribute.Key == "name" {
						name = attribute.Val
					}
					if attribute.Key == "content" {
						value = attribute.Val
					}
				}
				if strings.EqualFold(name, "description") && strings.TrimSpace(value) != "" {
					textParts = append(textParts, value)
				}
			}
		}
		if node.Type == html.TextNode && strings.TrimSpace(node.Data) != "" {
			if inTitle {
				titleParts = append(titleParts, node.Data)
			} else {
				textParts = append(textParts, node.Data)
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			walk(child, inTitle)
		}
	}
	walk(document, false)
	return strings.Join(strings.Fields(strings.Join(titleParts, " ")), " "), language,
		strings.Join(strings.Fields(strings.Join(textParts, " ")), " "), nil
}

func boundedUTF8(value string, maximum int) (string, bool) {
	if len(value) <= maximum {
		return value, false
	}
	end := maximum
	for end > 0 && !utf8.ValidString(value[:end]) {
		end--
	}
	return value[:end], true
}
