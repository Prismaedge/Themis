// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

// browserWarning is the server-side record of a warn decision awaiting a user
// choice. It carries metadata and the content fingerprint only — never content.
type browserWarning struct {
	attemptID       string
	artifactID      string
	provider        string
	action          string
	artifactKind    string
	mediaType       string
	declaredSize    int
	fingerprint     string
	decision        browserproto.BrowserDecision
	policyVersion   string
	endpointUser    string
	host            string
	channel         string
	suppressLogging bool
	expires         time.Time
}

const maxBrowserWarnings = 256

type browserWarningStore struct {
	mu    sync.Mutex
	items map[string]browserWarning
	order []string
}

func newBrowserWarningStore() *browserWarningStore {
	return &browserWarningStore{items: make(map[string]browserWarning)}
}

func (s *browserWarningStore) put(warning browserWarning) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(time.Now().UTC())
	if _, exists := s.items[warning.attemptID]; !exists {
		s.order = append(s.order, warning.attemptID)
	}
	s.items[warning.attemptID] = warning
	for len(s.order) > maxBrowserWarnings {
		oldest := s.order[0]
		s.order = s.order[1:]
		delete(s.items, oldest)
	}
}

// take removes and returns the warning when it exists and is unexpired.
func (s *browserWarningStore) take(attemptID string, now time.Time) (browserWarning, bool) {
	if s == nil {
		return browserWarning{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	warning, ok := s.items[attemptID]
	if !ok {
		return browserWarning{}, false
	}
	delete(s.items, attemptID)
	for index, id := range s.order {
		if id == attemptID {
			s.order = append(s.order[:index], s.order[index+1:]...)
			break
		}
	}
	if !warning.expires.IsZero() && now.After(warning.expires) {
		return browserWarning{}, false
	}
	return warning, true
}

func (s *browserWarningStore) evictExpiredLocked(now time.Time) {
	kept := s.order[:0]
	for _, id := range s.order {
		warning, ok := s.items[id]
		if !ok {
			continue
		}
		if !warning.expires.IsZero() && now.After(warning.expires) {
			delete(s.items, id)
			continue
		}
		kept = append(kept, id)
	}
	s.order = kept
}
