// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

// Package urlfeed implements Themis's central, provider-neutral URL verdict
// store and authenticated HTTP boundary. Feed content is public classification
// data; no endpoint browsing history is persisted by this package.
package urlfeed

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
	_ "modernc.org/sqlite"
)

const verdictTTL = 15 * time.Minute

type Store struct {
	db         *sql.DB
	now        func() time.Time
	reviewedMu sync.Mutex
}

type SourceStatus struct {
	Name       string    `json:"name"`
	Version    string    `json:"version"`
	License    string    `json:"license"`
	EntryCount int       `json:"entry_count"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type SourceUpdate struct {
	Name    string
	Version string
	License string
	Write   func(context.Context, *Inserter) error
}

type Inserter struct {
	tx         *sql.Tx
	category   *sql.Stmt
	url        *sql.Stmt
	source     string
	entryCount int
}

func Open(file string) (*Store, error) {
	if strings.TrimSpace(file) == "" {
		return nil, fmt.Errorf("database path is required")
	}
	db, err := sql.Open("sqlite", file)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	store := &Store{db: db, now: time.Now}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, `PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;`); err != nil {
		db.Close()
		return nil, fmt.Errorf("initialize verdict database: %w", err)
	}
	if _, err := db.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS category_entries (host TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY(host, category, source));
		CREATE INDEX IF NOT EXISTS category_entries_host ON category_entries(host);
		CREATE TABLE IF NOT EXISTS url_entries (url_key TEXT NOT NULL, category TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY(url_key, category, source));
		CREATE INDEX IF NOT EXISTS url_entries_key ON url_entries(url_key);
		CREATE TABLE IF NOT EXISTS sources (name TEXT PRIMARY KEY, version TEXT NOT NULL, license TEXT NOT NULL, entry_count INTEGER NOT NULL, updated_at TEXT NOT NULL);
		CREATE TABLE IF NOT EXISTS control_config (id INTEGER PRIMARY KEY CHECK(id=1), payload TEXT NOT NULL);
	`); err != nil {
		db.Close()
		return nil, fmt.Errorf("create verdict schema: %w", err)
	}
	return store, nil
}

func (s *Store) Close() error { return s.db.Close() }

func validSourceField(value string, maximum int) bool {
	return value != "" && len(value) <= maximum && !strings.ContainsAny(value, "\x00\r\n")
}

func (s *Store) ReplaceSource(ctx context.Context, update SourceUpdate) error {
	return s.replaceSource(ctx, update, false)
}

func (s *Store) replaceSource(ctx context.Context, update SourceUpdate, allowEmpty bool) error {
	if !validSourceField(update.Name, 64) || !validSourceField(update.Version, 128) || !validSourceField(update.License, 256) || update.Write == nil {
		return fmt.Errorf("invalid source metadata")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range []string{"category_entries", "url_entries"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE source=?`, update.Name); err != nil {
			return err
		}
	}
	categoryStatement, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO category_entries(host, category, source) VALUES(?, ?, ?)`)
	if err != nil {
		return err
	}
	defer categoryStatement.Close()
	urlStatement, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO url_entries(url_key, category, source) VALUES(?, ?, ?)`)
	if err != nil {
		return err
	}
	defer urlStatement.Close()
	inserter := &Inserter{tx: tx, category: categoryStatement, url: urlStatement, source: update.Name}
	if err := update.Write(ctx, inserter); err != nil {
		return err
	}
	if !allowEmpty && inserter.entryCount == 0 {
		return fmt.Errorf("source produced no entries; existing data was preserved")
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO sources(name, version, license, entry_count, updated_at) VALUES(?, ?, ?, ?, ?)`, update.Name, update.Version, update.License, inserter.entryCount, s.now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit()
}

func NormalizeHost(value string) (string, error) {
	value = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if value == "" || len(value) > 253 || strings.ContainsAny(value, "/\\@?#\x00\r\n") {
		return "", fmt.Errorf("invalid host")
	}
	if ip := net.ParseIP(value); ip != nil {
		return ip.String(), nil
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil || ascii == "" {
		return "", fmt.Errorf("invalid host")
	}
	for _, label := range strings.Split(ascii, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("invalid host")
		}
	}
	return ascii, nil
}

func normalizeURLKey(raw string) (string, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || parsed.Scheme != "http" && parsed.Scheme != "https" || len(raw) > 2048 {
		return "", "", fmt.Errorf("invalid URL")
	}
	host, err := NormalizeHost(parsed.Hostname())
	if err != nil {
		return "", "", err
	}
	keyHost := host
	port := parsed.Port()
	if port != "" && !(parsed.Scheme == "https" && port == "443" || parsed.Scheme == "http" && port == "80") {
		keyHost += ":" + port
	}
	requestPath := parsed.EscapedPath()
	if requestPath == "" {
		requestPath = "/"
	}
	return host, keyHost + requestPath + func() string {
		if parsed.RawQuery != "" {
			return "?" + parsed.RawQuery
		}
		return ""
	}(), nil
}

func (i *Inserter) AddCategory(ctx context.Context, host, category string) error {
	host, err := NormalizeHost(host)
	if err != nil {
		return err
	}
	category = themis.CanonicalURLCategory(category)
	if !validSourceField(category, 64) {
		return fmt.Errorf("invalid category")
	}
	if _, err := i.category.ExecContext(ctx, host, category, i.source); err != nil {
		return err
	}
	i.entryCount++
	return nil
}

func (i *Inserter) AddURL(ctx context.Context, rawURL, category string) error {
	_, key, err := normalizeURLKey(rawURL)
	if err != nil {
		return err
	}
	category = themis.CanonicalURLCategory(category)
	if !validSourceField(category, 64) {
		return fmt.Errorf("invalid URL category")
	}
	if _, err := i.url.ExecContext(ctx, key, category, i.source); err != nil {
		return err
	}
	i.entryCount++
	return nil
}

func hostCandidates(host string) []string {
	result := []string{host}
	if net.ParseIP(host) != nil {
		return result
	}
	candidate := host
	for {
		base, err := publicsuffix.EffectiveTLDPlusOne(candidate)
		if err != nil || candidate == base {
			break
		}
		dot := strings.Index(candidate, ".")
		if dot < 0 {
			break
		}
		candidate = candidate[dot+1:]
		result = append(result, candidate)
	}
	return result
}

func (s *Store) Lookup(ctx context.Context, rawURL string) (themis.URLVerdict, error) {
	host, key, err := normalizeURLKey(rawURL)
	if err != nil {
		return themis.URLVerdict{}, err
	}
	categories := make(map[string]bool)
	candidates := hostCandidates(host)
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(candidates)), ",")
	arguments := make([]any, len(candidates))
	for index, candidate := range candidates {
		arguments[index] = candidate
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT category FROM category_entries WHERE host IN (`+placeholders+`)`, arguments...)
	if err != nil {
		return themis.URLVerdict{}, err
	}
	for rows.Next() {
		var category string
		if err := rows.Scan(&category); err != nil {
			rows.Close()
			return themis.URLVerdict{}, err
		}
		categories[category] = true
	}
	if err := rows.Close(); err != nil {
		return themis.URLVerdict{}, err
	}
	urlRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT category FROM url_entries WHERE url_key=?`, key)
	if err != nil {
		return themis.URLVerdict{}, err
	}
	for urlRows.Next() {
		var category string
		if err := urlRows.Scan(&category); err != nil {
			urlRows.Close()
			return themis.URLVerdict{}, err
		}
		categories[category] = true
	}
	if err := urlRows.Close(); err != nil {
		return themis.URLVerdict{}, err
	}
	result := make([]string, 0, len(categories))
	for category := range categories {
		result = append(result, category)
	}
	sort.Strings(result)
	if len(result) == 0 {
		result = []string{"unknown"}
	}
	version, err := s.providerVersion(ctx)
	if err != nil {
		return themis.URLVerdict{}, err
	}
	return themis.URLVerdict{Provider: "themis-open-verdict", ProviderVersion: version, Categories: result, Confidence: 0, ExpiresAt: s.now().UTC().Add(verdictTTL)}, nil
}

func (s *Store) providerVersion(ctx context.Context) (string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, version FROM sources ORDER BY name`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	hash := sha256.New()
	count := 0
	for rows.Next() {
		var name, version string
		if err := rows.Scan(&name, &version); err != nil {
			return "", err
		}
		_, _ = hash.Write([]byte(name + "\n" + version + "\n"))
		count++
	}
	if count == 0 {
		return "empty", nil
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))[:16], nil
}

func (s *Store) Status(ctx context.Context) ([]SourceStatus, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, version, license, entry_count, updated_at FROM sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []SourceStatus{}
	for rows.Next() {
		var status SourceStatus
		var updated string
		if err := rows.Scan(&status.Name, &status.Version, &status.License, &status.EntryCount, &updated); err != nil {
			return nil, err
		}
		status.UpdatedAt, err = time.Parse(time.RFC3339Nano, updated)
		if err != nil {
			return nil, err
		}
		result = append(result, status)
	}
	return result, rows.Err()
}
