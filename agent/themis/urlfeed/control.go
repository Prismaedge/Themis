// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package urlfeed

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"
)

const (
	DefaultUT1URL                  = "https://heimdall2.ut-capitole.fr/blacklists/download/blacklists.tar.gz"
	DefaultPhishingDomainsURL      = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
	DefaultPhishingDomainsChecksum = "https://raw.githubusercontent.com/Phishing-Database/checksums/master/phishing-domains-ACTIVE.txt.sha256"
	DefaultPhishingLinksURL        = "https://phish.co.za/latest/phishing-links-ACTIVE.txt"
	DefaultPhishingLinksChecksum   = "https://raw.githubusercontent.com/Phishing-Database/checksums/master/phishing-links-ACTIVE.txt.sha256"
)

type FeedControl struct {
	Enabled        bool   `json:"enabled"`
	URL            string `json:"url"`
	ChecksumURL    string `json:"checksum_url,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	IntervalHours  int    `json:"interval_hours"`
}

type ControlConfig struct {
	UpdateEnabled   bool        `json:"update_enabled"`
	UT1             FeedControl `json:"ut1"`
	PhishingDomains FeedControl `json:"phishing_domains"`
	PhishingLinks   FeedControl `json:"phishing_links"`
}

func DefaultControlConfig() ControlConfig {
	return ControlConfig{
		UpdateEnabled:   false,
		UT1:             FeedControl{Enabled: true, URL: DefaultUT1URL, IntervalHours: 24},
		PhishingDomains: FeedControl{Enabled: true, URL: DefaultPhishingDomainsURL, ChecksumURL: DefaultPhishingDomainsChecksum, IntervalHours: 6},
		PhishingLinks:   FeedControl{Enabled: true, URL: DefaultPhishingLinksURL, ChecksumURL: DefaultPhishingLinksChecksum, IntervalHours: 6},
	}
}

func normalizeFeedControl(feed FeedControl, checksumRequired bool) error {
	if err := validFeedURL(feed.URL); err != nil {
		return err
	}
	if feed.IntervalHours < 1 || feed.IntervalHours > 720 {
		return fmt.Errorf("feed interval must be 1–720 hours")
	}
	if checksumRequired {
		if feed.ExpectedSHA256 == "" && feed.ChecksumURL == "" {
			return fmt.Errorf("checksum URL or pinned SHA-256 is required")
		}
		if feed.ChecksumURL != "" {
			if err := validFeedURL(feed.ChecksumURL); err != nil {
				return err
			}
		}
		if feed.ExpectedSHA256 != "" {
			decoded, err := hex.DecodeString(feed.ExpectedSHA256)
			if err != nil || len(decoded) != 32 {
				return fmt.Errorf("invalid pinned SHA-256")
			}
		}
	} else if feed.ChecksumURL != "" || feed.ExpectedSHA256 != "" {
		return fmt.Errorf("checksum fields are not supported for this source")
	}
	return nil
}

func NormalizeControlConfig(config ControlConfig) (ControlConfig, error) {
	if err := normalizeFeedControl(config.UT1, false); err != nil {
		return ControlConfig{}, fmt.Errorf("UT1: %w", err)
	}
	if err := normalizeFeedControl(config.PhishingDomains, true); err != nil {
		return ControlConfig{}, fmt.Errorf("phishing domains: %w", err)
	}
	if err := normalizeFeedControl(config.PhishingLinks, true); err != nil {
		return ControlConfig{}, fmt.Errorf("phishing links: %w", err)
	}
	return config, nil
}

func (s *Store) GetControl(ctx context.Context) (ControlConfig, error) {
	var payload string
	err := s.db.QueryRowContext(ctx, `SELECT payload FROM control_config WHERE id=1`).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultControlConfig(), nil
	}
	if err != nil {
		return ControlConfig{}, err
	}
	var config ControlConfig
	decoder := json.NewDecoder(strings.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return ControlConfig{}, fmt.Errorf("invalid stored control configuration")
	}
	return NormalizeControlConfig(config)
}

func (s *Store) SetControl(ctx context.Context, config ControlConfig) error {
	normalized, err := NormalizeControlConfig(config)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(normalized)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `INSERT OR REPLACE INTO control_config(id, payload) VALUES(1, ?)`, payload)
	return err
}

type controller struct {
	lastAttempt map[string]time.Time
}

// RunController polls the database-backed control configuration and performs
// due updates sequentially. Management can change sources without restarting
// the container; failed sources retry after a bounded five-minute backoff.
func RunController(ctx context.Context, store *Store, client *FeedClient, enable bool) {
	if enable {
		config, err := store.GetControl(ctx)
		if err == nil {
			config.UpdateEnabled = true
			_ = store.SetControl(ctx, config)
		}
	}
	runner := &controller{lastAttempt: make(map[string]time.Time)}
	for {
		if err := runner.run(ctx, store, client); err != nil {
			log.Printf("managed feed update failed: %v", err)
		}
		timer := time.NewTimer(time.Minute)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *controller) due(name string, status map[string]SourceStatus, interval int, now time.Time) bool {
	if attempt, ok := c.lastAttempt[name]; ok && now.Sub(attempt) < 5*time.Minute {
		return false
	}
	source, ok := status[name]
	return !ok || now.Sub(source.UpdatedAt) >= time.Duration(interval)*time.Hour
}

func (c *controller) run(ctx context.Context, store *Store, client *FeedClient) error {
	config, err := store.GetControl(ctx)
	if err != nil || !config.UpdateEnabled {
		return err
	}
	statusList, err := store.Status(ctx)
	if err != nil {
		return err
	}
	status := make(map[string]SourceStatus, len(statusList))
	for _, source := range statusList {
		status[source.Name] = source
	}
	now := time.Now().UTC()
	var failures []error
	if config.UT1.Enabled && c.due("ut1", status, config.UT1.IntervalHours, now) {
		c.lastAttempt["ut1"] = now
		if err := ImportUT1(ctx, store, client, config.UT1.URL); err != nil {
			failures = append(failures, fmt.Errorf("ut1: %w", err))
		}
	}
	for _, item := range []struct {
		name string
		feed FeedControl
		kind string
	}{
		{name: "phishing-database-domains", feed: config.PhishingDomains, kind: "domain"},
		{name: "phishing-database-links", feed: config.PhishingLinks, kind: "url"},
	} {
		if !item.feed.Enabled || !c.due(item.name, status, item.feed.IntervalHours, now) {
			continue
		}
		c.lastAttempt[item.name] = now
		feed := TextFeed{Name: item.name, URL: item.feed.URL, ChecksumURL: item.feed.ChecksumURL, ExpectedSHA256: item.feed.ExpectedSHA256, Kind: item.kind, License: "MIT — Phishing.Database"}
		if err := ImportTextFeed(ctx, store, client, feed); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", item.name, err))
		}
	}
	return errors.Join(failures...)
}
