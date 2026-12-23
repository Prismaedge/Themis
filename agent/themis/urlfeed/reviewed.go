// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0
package urlfeed

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/Prismaedge/Themis/agent/themis"
)

const reviewedSourceName = "themis-reviewed"

var ErrReviewedStaleRevision = errors.New("stale reviewed classification revision")
var ErrReviewedRevisionConflict = errors.New("conflicting reviewed classification revision")

type ReviewedEntry struct {
	Host       string   `json:"host"`
	Categories []string `json:"categories"`
}

type ReviewedSnapshot struct {
	Revision uint64          `json:"revision"`
	Entries  []ReviewedEntry `json:"entries"`
}

type ReviewedResult struct {
	Revision        uint64 `json:"revision"`
	EntryCount      int    `json:"entry_count"`
	ProviderVersion string `json:"provider_version"`
}

func normalizedReviewedSnapshot(input ReviewedSnapshot) (ReviewedSnapshot, int, error) {
	if len(input.Entries) > 10000 {
		return ReviewedSnapshot{}, 0, fmt.Errorf("invalid reviewed entry limit")
	}
	hosts := make(map[string]bool)
	result := ReviewedSnapshot{Revision: input.Revision, Entries: make([]ReviewedEntry, 0, len(input.Entries))}
	count := 0
	for _, entry := range input.Entries {
		host, err := NormalizeHost(entry.Host)
		if err != nil || net.ParseIP(host) != nil || hosts[host] || len(entry.Categories) < 1 || len(entry.Categories) > 16 {
			return ReviewedSnapshot{}, 0, fmt.Errorf("invalid or duplicate reviewed host")
		}
		hosts[host] = true
		seen := make(map[string]bool)
		categories := make([]string, 0, len(entry.Categories))
		for _, value := range entry.Categories {
			category := themis.CanonicalURLCategory(value)
			if category == "unknown" || category == "uncategorized" || !validSourceField(category, 64) {
				return ReviewedSnapshot{}, 0, fmt.Errorf("invalid reviewed category")
			}
			if !seen[category] {
				seen[category] = true
				categories = append(categories, category)
				count++
			}
		}
		sort.Strings(categories)
		result.Entries = append(result.Entries, ReviewedEntry{Host: host, Categories: categories})
	}
	sort.Slice(result.Entries, func(i, j int) bool { return result.Entries[i].Host < result.Entries[j].Host })
	return result, count, nil
}

func reviewedVersion(snapshot ReviewedSnapshot) (string, error) {
	encoded, err := json.Marshal(snapshot.Entries)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return strconv.FormatUint(snapshot.Revision, 10) + ":" + hex.EncodeToString(digest[:])[:16], nil
}

func currentReviewedVersion(ctx context.Context, store *Store) (uint64, string, error) {
	var version string
	err := store.db.QueryRowContext(ctx, `SELECT version FROM sources WHERE name=?`, reviewedSourceName).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", err
	}
	parts := strings.SplitN(version, ":", 2)
	revision, parseErr := strconv.ParseUint(parts[0], 10, 64)
	if parseErr != nil {
		return 0, version, nil
	}
	return revision, version, nil
}

func (s *Store) ReplaceReviewed(ctx context.Context, input ReviewedSnapshot) (ReviewedResult, error) {
	if input.Revision == 0 {
		return ReviewedResult{}, ErrReviewedStaleRevision
	}
	snapshot, count, err := normalizedReviewedSnapshot(input)
	if err != nil {
		return ReviewedResult{}, err
	}
	version, err := reviewedVersion(snapshot)
	if err != nil {
		return ReviewedResult{}, err
	}
	s.reviewedMu.Lock()
	defer s.reviewedMu.Unlock()
	currentRevision, currentVersion, err := currentReviewedVersion(ctx, s)
	if err != nil {
		return ReviewedResult{}, err
	}
	if snapshot.Revision < currentRevision {
		return ReviewedResult{}, ErrReviewedStaleRevision
	}
	if snapshot.Revision == currentRevision {
		if currentVersion != version {
			return ReviewedResult{}, ErrReviewedRevisionConflict
		}
	} else {
		snapshotCopy := snapshot
		err = s.replaceSource(ctx, SourceUpdate{Name: reviewedSourceName, Version: version, License: "Organization-reviewed classifications", Write: func(ctx context.Context, inserter *Inserter) error {
			for _, entry := range snapshotCopy.Entries {
				for _, category := range entry.Categories {
					if err := inserter.AddCategory(ctx, entry.Host, category); err != nil {
						return err
					}
				}
			}
			return nil
		}}, true)
		if err != nil {
			return ReviewedResult{}, err
		}
	}
	providerVersion, err := s.providerVersion(ctx)
	if err != nil {
		return ReviewedResult{}, err
	}
	return ReviewedResult{Revision: snapshot.Revision, EntryCount: count, ProviderVersion: providerVersion}, nil
}
