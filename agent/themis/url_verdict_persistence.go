// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

const maxVerdictCacheFileBytes = 32 * 1024 * 1024

type persistedVerdict struct {
	Key      string     `json:"key"`
	Verdict  URLVerdict `json:"verdict"`
	StoredAt time.Time  `json:"stored_at"`
}

type persistedVerdictFile struct {
	Version int                `json:"version"`
	Entries []persistedVerdict `json:"entries"`
}

type diskVerdictCache struct {
	path string
}

func (d *diskVerdictCache) load() (map[string]cachedURLVerdict, error) {
	result := make(map[string]cachedURLVerdict)
	file, err := os.Open(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return result, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, maxVerdictCacheFileBytes+1))
	decoder.DisallowUnknownFields()
	var stored persistedVerdictFile
	if err := decoder.Decode(&stored); err != nil {
		return nil, fmt.Errorf("invalid URL verdict cache")
	}
	if stored.Version != 1 || len(stored.Entries) > 10000 {
		return nil, fmt.Errorf("invalid URL verdict cache contents")
	}
	for _, entry := range stored.Entries {
		if entry.Key == "" || entry.StoredAt.IsZero() {
			return nil, fmt.Errorf("invalid URL verdict cache entry")
		}
		normalized, err := normalizedVerdictURL(entry.Key)
		if err != nil || normalized != entry.Key {
			return nil, fmt.Errorf("invalid URL verdict cache destination")
		}
		// Validate the provider's original freshness interval relative to the
		// original observation, not the current time. Expired entries may still
		// be eligible for the separately configured stale-on-error fallback.
		if err := validateURLVerdict(entry.Verdict, entry.StoredAt.Add(-time.Nanosecond)); err != nil {
			return nil, fmt.Errorf("invalid cached verdict")
		}
		result[entry.Key] = cachedURLVerdict{verdict: cloneURLVerdict(entry.Verdict), stored: entry.StoredAt}
	}
	return result, nil
}

func (d *diskVerdictCache) save(items map[string]cachedURLVerdict) error {
	if d == nil || d.path == "" {
		return nil
	}
	entries := make([]persistedVerdict, 0, len(items))
	for key, item := range items {
		entries = append(entries, persistedVerdict{Key: key, Verdict: cloneURLVerdict(item.verdict), StoredAt: item.stored})
	}
	payload, err := json.Marshal(persistedVerdictFile{Version: 1, Entries: entries})
	if err != nil {
		return err
	}
	if len(payload) > maxVerdictCacheFileBytes {
		return fmt.Errorf("URL verdict cache exceeds its size limit")
	}
	directory := filepath.Dir(d.path)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".url-verdict-cache-")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(payload); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, d.path)
}
