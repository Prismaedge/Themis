// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// URLVerdict is the provider-neutral result of a trusted category/reputation
// lookup. Providers return classification metadata only; Themis owns the final
// allow, block, or ask decision.
type URLVerdict struct {
	Provider        string    `json:"provider"`
	ProviderVersion string    `json:"provider_version"`
	Categories      []string  `json:"categories"`
	Confidence      float64   `json:"confidence"`
	ExpiresAt       time.Time `json:"expires_at"`
	ObservedAt      time.Time `json:"observed_at,omitempty"`
	Stale           bool      `json:"stale,omitempty"`
}

// URLVerdictProvider classifies a destination without receiving page content,
// credentials, or a password field value.
type URLVerdictProvider interface {
	LookupURL(context.Context, string) (URLVerdict, error)
}

type cachedURLVerdict struct {
	verdict URLVerdict
	stored  time.Time
}

type urlVerdictCache struct {
	provider   URLVerdictProvider
	mu         sync.Mutex
	items      map[string]cachedURLVerdict
	now        func() time.Time
	disk       *diskVerdictCache
	retention  time.Duration
	allowStale bool
	revision   uint64
}

func newURLVerdictCache(provider URLVerdictProvider) *urlVerdictCache {
	cache, _ := newPersistentURLVerdictCache(provider, "")
	return cache
}

func newPersistentURLVerdictCache(provider URLVerdictProvider, file string) (*urlVerdictCache, error) {
	cache := &urlVerdictCache{provider: provider, items: make(map[string]cachedURLVerdict), now: time.Now, retention: 30 * 24 * time.Hour, allowStale: true}
	if file != "" {
		cache.disk = &diskVerdictCache{path: file}
		items, err := cache.disk.load()
		if err != nil {
			return nil, err
		}
		cache.items = items
	}
	return cache, nil
}

func normalizedVerdictURL(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Hostname() == "" || parsed.User != nil {
		return "", fmt.Errorf("invalid navigation URL")
	}
	parsed.Fragment = ""
	return parsed.String(), nil
}

func validateURLVerdict(verdict URLVerdict, now time.Time) error {
	if strings.TrimSpace(verdict.Provider) == "" || len(verdict.Provider) > 128 || len(verdict.ProviderVersion) > 64 || len(verdict.Categories) > 16 || verdict.Confidence < 0 || verdict.Confidence > 1 {
		return fmt.Errorf("invalid URL verdict metadata")
	}
	seen := make(map[string]bool)
	for _, category := range verdict.Categories {
		category = strings.ToLower(strings.TrimSpace(category))
		if category == "" || len(category) > 64 || strings.ContainsAny(category, "\x00\r\n") || seen[category] {
			return fmt.Errorf("invalid URL verdict category")
		}
		seen[category] = true
	}
	if verdict.ExpiresAt.IsZero() || !verdict.ExpiresAt.After(now) || verdict.ExpiresAt.After(now.Add(24*time.Hour)) {
		return fmt.Errorf("invalid URL verdict expiry")
	}
	return nil
}

func (c *urlVerdictCache) setPolicy(retentionDays int, allowStale bool) error {
	if retentionDays < 1 || retentionDays > 30 {
		return fmt.Errorf("URL verdict cache retention must be 1–30 days")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.retention = time.Duration(retentionDays) * 24 * time.Hour
	c.allowStale = allowStale
	return nil
}

func (c *urlVerdictCache) setRevision(revision uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if revision == 0 || revision <= c.revision {
		return
	}
	c.revision = revision
	c.items = make(map[string]cachedURLVerdict)
	if c.disk != nil {
		if err := c.disk.save(c.items); err != nil {
			log.Printf("URL verdict cache persistence failed")
		}
	}
}

func (c *urlVerdictCache) lookup(ctx context.Context, rawURL string) (URLVerdict, error) {
	normalized, err := normalizedVerdictURL(rawURL)
	if err != nil {
		return URLVerdict{}, err
	}
	cacheKey := normalized
	if scoped, ok := c.provider.(interface{ VerdictScope() string }); ok && scoped.VerdictScope() == "host" {
		destination, _ := url.Parse(normalized)
		destination.Path, destination.RawPath, destination.RawQuery, destination.Fragment = "/", "", "", ""
		cacheKey = destination.String()
	}
	now := c.now().UTC()
	c.mu.Lock()
	cached, ok := c.items[cacheKey]
	if ok && cached.verdict.ExpiresAt.After(now) {
		c.mu.Unlock()
		return cloneURLVerdict(cached.verdict), nil
	}
	if ok && !now.Before(cached.stored.Add(c.retention)) {
		delete(c.items, cacheKey)
		ok = false
	}
	c.mu.Unlock()
	if c.provider == nil {
		return URLVerdict{}, fmt.Errorf("URL verdict provider is not configured")
	}
	verdict, err := c.provider.LookupURL(ctx, normalized)
	if err != nil {
		c.mu.Lock()
		allowStale := c.allowStale && ok && now.Before(cached.stored.Add(c.retention))
		c.mu.Unlock()
		if allowStale {
			stale := cloneURLVerdict(cached.verdict)
			stale.Stale = true
			return stale, nil
		}
		return URLVerdict{}, err
	}
	verdict.Provider = strings.TrimSpace(verdict.Provider)
	if len(verdict.Categories) > 16 {
		return URLVerdict{}, fmt.Errorf("too many URL verdict categories")
	}
	verdict.Categories = canonicalURLCategories(verdict.Categories)
	if err := validateURLVerdict(verdict, now); err != nil {
		return URLVerdict{}, err
	}
	verdict.ObservedAt = now
	verdict.Stale = false
	c.mu.Lock()
	for key, item := range c.items {
		if !now.Before(item.stored.Add(c.retention)) {
			delete(c.items, key)
		}
	}
	if len(c.items) >= 10000 {
		var oldestKey string
		var oldest time.Time
		for key, item := range c.items {
			if oldestKey == "" || item.stored.Before(oldest) {
				oldestKey, oldest = key, item.stored
			}
		}
		delete(c.items, oldestKey)
	}
	c.items[cacheKey] = cachedURLVerdict{verdict: cloneURLVerdict(verdict), stored: now}
	if c.disk != nil {
		if err := c.disk.save(c.items); err != nil {
			log.Printf("URL verdict cache persistence failed")
		}
	}
	c.mu.Unlock()
	return cloneURLVerdict(verdict), nil
}

func cloneURLVerdict(verdict URLVerdict) URLVerdict {
	verdict.Categories = append([]string(nil), verdict.Categories...)
	return verdict
}

// LookupURLVerdict performs a trusted, cached destination classification for
// Search Reputation without generating a policy event for every displayed link.
func (e *Engine) LookupURLVerdict(ctx context.Context, rawURL string) (URLVerdict, error) {
	if e.urlVerdicts == nil {
		return URLVerdict{}, fmt.Errorf("URL verdict provider is not configured")
	}
	lookupContext, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return e.urlVerdicts.lookup(lookupContext, rawURL)
}

// HTTPURLVerdictProvider adapts a trusted JSON category/reputation service.
// The request contains only the destination URL. Response bodies are bounded
// and are never copied into findings or logs.
type HTTPURLVerdictProvider struct {
	Endpoint    string
	BearerToken string
	Client      *http.Client
	// Scope defaults to host. Use url only when exact URL IOC matching is
	// explicitly approved; that mode can disclose path and query metadata.
	Scope string
}

func (p *HTTPURLVerdictProvider) VerdictScope() string {
	if p.Scope == "" {
		return "host"
	}
	return p.Scope
}

func (p *HTTPURLVerdictProvider) LookupURL(ctx context.Context, rawURL string) (URLVerdict, error) {
	endpoint, err := url.Parse(p.Endpoint)
	if err != nil || endpoint.Host == "" || endpoint.User != nil || (endpoint.Scheme != "https" && endpoint.Scheme != "http") {
		return URLVerdict{}, fmt.Errorf("invalid URL verdict endpoint")
	}
	if endpoint.Scheme == "http" {
		host := endpoint.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return URLVerdict{}, fmt.Errorf("URL verdict provider requires HTTPS outside loopback")
		}
	}
	client := p.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	}
	normalized, err := normalizedVerdictURL(rawURL)
	if err != nil {
		return URLVerdict{}, err
	}
	scope := p.Scope
	if scope == "" {
		scope = "host"
	}
	if scope != "host" && scope != "url" {
		return URLVerdict{}, fmt.Errorf("invalid URL verdict scope")
	}
	if scope == "host" {
		destination, _ := url.Parse(normalized)
		destination.Path, destination.RawPath, destination.RawQuery, destination.Fragment = "/", "", "", ""
		normalized = destination.String()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.String(), strings.NewReader(mustURLJSON(normalized)))
	if err != nil {
		return URLVerdict{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if p.BearerToken != "" {
		request.Header.Set("Authorization", "Bearer "+p.BearerToken)
	}
	response, err := client.Do(request)
	if err != nil {
		return URLVerdict{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return URLVerdict{}, fmt.Errorf("URL verdict provider returned status %d", response.StatusCode)
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 64<<10))
	decoder.DisallowUnknownFields()
	var verdict URLVerdict
	if err := decoder.Decode(&verdict); err != nil {
		return URLVerdict{}, fmt.Errorf("invalid URL verdict response")
	}
	return verdict, nil
}

func mustURLJSON(rawURL string) string {
	payload, _ := json.Marshal(struct {
		URL string `json:"url"`
	}{URL: rawURL})
	return string(payload)
}
