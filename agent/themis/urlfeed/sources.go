// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package urlfeed

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/Prismaedge/Themis/agent/themis"
)

const (
	maxChecksumBytes   = 64 * 1024
	maxTextFeedBytes   = 128 * 1024 * 1024
	maxUT1ArchiveBytes = 256 * 1024 * 1024
	maxUT1MemberBytes  = 256 * 1024 * 1024
)

type FeedClient struct {
	Client *http.Client
}

type Download struct {
	Path   string
	SHA256 string
}

func (d *Download) Close() error { return os.Remove(d.Path) }

func (c *FeedClient) httpClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}

func validFeedURL(raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Hostname() == "" || parsed.Scheme != "https" && parsed.Scheme != "http" {
		return fmt.Errorf("invalid feed URL")
	}
	if parsed.Scheme == "http" {
		ip := net.ParseIP(parsed.Hostname())
		if parsed.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return fmt.Errorf("feed download requires HTTPS outside loopback")
		}
	}
	return nil
}

func (c *FeedClient) Download(ctx context.Context, rawURL string, maximum int64) (*Download, error) {
	if err := validFeedURL(rawURL); err != nil {
		return nil, err
	}
	if maximum <= 0 {
		return nil, fmt.Errorf("invalid download limit")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	response, err := c.httpClient().Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feed returned HTTP %d", response.StatusCode)
	}
	if response.ContentLength > maximum {
		return nil, fmt.Errorf("feed exceeds download limit")
	}
	file, err := os.CreateTemp("", "themis-url-feed-")
	if err != nil {
		return nil, err
	}
	name := file.Name()
	hash := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(file, hash), io.LimitReader(response.Body, maximum+1))
	closeErr := file.Close()
	if copyErr != nil || closeErr != nil || written > maximum {
		os.Remove(name)
		return nil, fmt.Errorf("feed download was incomplete or exceeded its limit")
	}
	return &Download{Path: name, SHA256: hex.EncodeToString(hash.Sum(nil))}, nil
}

var checksumPattern = regexp.MustCompile(`(?i)\b[a-f0-9]{64}\b`)

func (c *FeedClient) Checksum(ctx context.Context, rawURL string) (string, error) {
	download, err := c.Download(ctx, rawURL, maxChecksumBytes)
	if err != nil {
		return "", err
	}
	defer download.Close()
	data, err := os.ReadFile(download.Path)
	if err != nil {
		return "", err
	}
	checksum := checksumPattern.Find(data)
	if len(checksum) != 64 {
		return "", fmt.Errorf("checksum file did not contain a SHA-256 digest")
	}
	return strings.ToLower(string(checksum)), nil
}

func (c *FeedClient) VerifiedDownload(ctx context.Context, rawURL, checksumURL, expected string, maximum int64) (*Download, error) {
	if expected == "" {
		if checksumURL == "" {
			return nil, fmt.Errorf("a checksum URL or pinned checksum is required")
		}
		var err error
		expected, err = c.Checksum(ctx, checksumURL)
		if err != nil {
			return nil, err
		}
	}
	decoded, err := hex.DecodeString(expected)
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("invalid expected SHA-256")
	}
	download, err := c.Download(ctx, rawURL, maximum)
	if err != nil {
		return nil, err
	}
	actual, _ := hex.DecodeString(download.SHA256)
	if subtle.ConstantTimeCompare(decoded, actual) != 1 {
		download.Close()
		return nil, fmt.Errorf("feed SHA-256 mismatch; existing data was preserved")
	}
	return download, nil
}

func readLines(reader io.Reader, consume func(string) error) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 32*1024), 64*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if err := consume(line); err != nil {
			return err
		}
	}
	return scanner.Err()
}

var skippedUT1Categories = map[string]bool{
	"examen_pix": true, "tricheur_pix": true, "reaffected": true,
}

// ImportUT1 streams a UT1 SquidGuard archive into one transaction. Archive
// paths are inspected but never materialized, and an invalid entry rolls back
// the entire source update.
func ImportUT1(ctx context.Context, store *Store, client *FeedClient, archiveURL string) error {
	download, err := client.Download(ctx, archiveURL, maxUT1ArchiveBytes)
	if err != nil {
		return err
	}
	defer download.Close()
	return store.ReplaceSource(ctx, SourceUpdate{Name: "ut1", Version: download.SHA256, License: "CC BY-SA 4.0 — Université Toulouse Capitole / Fabrice Prigent", Write: func(ctx context.Context, inserter *Inserter) error {
		file, err := os.Open(download.Path)
		if err != nil {
			return err
		}
		defer file.Close()
		compressed, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("invalid UT1 gzip archive")
		}
		defer compressed.Close()
		archive := tar.NewReader(compressed)
		for {
			header, err := archive.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return fmt.Errorf("invalid UT1 tar archive")
			}
			clean := path.Clean(header.Name)
			parts := strings.Split(clean, "/")
			if !header.FileInfo().Mode().IsRegular() || len(parts) != 3 || parts[0] != "blacklists" || parts[1] == "" || parts[1] == ".." || parts[2] != "domains" && parts[2] != "urls" {
				continue
			}
			category := themis.CanonicalURLCategory(parts[1])
			if category == "" || skippedUT1Categories[parts[1]] {
				continue
			}
			if header.Size < 0 || header.Size > maxUT1MemberBytes {
				return fmt.Errorf("UT1 member exceeds the size limit")
			}
			kind := parts[2]
			if err := readLines(io.LimitReader(archive, maxUT1MemberBytes+1), func(line string) error {
				if kind == "domains" {
					return inserter.AddCategory(ctx, line, category)
				}
				if !strings.Contains(line, "://") {
					line = "https://" + line
				}
				return inserter.AddURL(ctx, line, category)
			}); err != nil {
				return fmt.Errorf("UT1 category import failed: %w", err)
			}
		}
	}})
}

type TextFeed struct {
	Name           string
	URL            string
	ChecksumURL    string
	ExpectedSHA256 string
	Kind           string
	License        string
}

func ImportTextFeed(ctx context.Context, store *Store, client *FeedClient, feed TextFeed) error {
	if feed.Kind != "domain" && feed.Kind != "url" || !validSourceField(feed.Name, 64) || !validSourceField(feed.License, 256) {
		return fmt.Errorf("invalid text feed configuration")
	}
	download, err := client.VerifiedDownload(ctx, feed.URL, feed.ChecksumURL, feed.ExpectedSHA256, maxTextFeedBytes)
	if err != nil {
		return err
	}
	defer download.Close()
	return store.ReplaceSource(ctx, SourceUpdate{Name: feed.Name, Version: download.SHA256, License: feed.License, Write: func(ctx context.Context, inserter *Inserter) error {
		file, err := os.Open(download.Path)
		if err != nil {
			return err
		}
		defer file.Close()
		return readLines(file, func(line string) error {
			if feed.Kind == "domain" {
				return inserter.AddCategory(ctx, line, "phishing")
			}
			return inserter.AddURL(ctx, line, "phishing")
		})
	}})
}
