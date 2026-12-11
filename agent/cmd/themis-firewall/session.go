// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

const (
	defaultSessionDebounce = 8 * time.Second
	maxSessionPromptWait   = 45 * time.Second
	maxTrackedSessions     = 256
	maxSessionWork         = 64
)

type trackedSession struct {
	outbound       *themis.Event
	inbound        *themis.Event
	findings       []themis.Finding
	outboundEvents int
	inboundEvents  int
	firstActivity  time.Time
	lastActivity   time.Time
	timer          *time.Timer
}

func (session *trackedSession) snapshot() sessionTurnSnapshot {
	snapshot := sessionTurnSnapshot{findings: append([]themis.Finding(nil), session.findings...), outboundEvents: session.outboundEvents, inboundEvents: session.inboundEvents}
	if session.outbound != nil {
		event := *session.outbound
		snapshot.outbound = event
	}
	if session.inbound != nil {
		event := *session.inbound
		snapshot.inbound = &event
		snapshot.complete = event.RedactedText != ""
	}
	return snapshot
}

type sessionTurnSnapshot struct {
	outbound       themis.Event
	inbound        *themis.Event
	findings       []themis.Finding
	complete       bool
	outboundEvents int
	inboundEvents  int
}

type sessionCoordinator struct {
	analyzer   *themis.GuardrailAnalyzer
	management *themis.HTTPEvidenceSink
	debounce   time.Duration
	maxWait    time.Duration
	mu         sync.Mutex
	sessions   map[string]*trackedSession
	work       chan sessionTurnSnapshot
	done       chan struct{}
	closeOnce  sync.Once
	ctx        context.Context
	cancel     context.CancelFunc
	queued     atomic.Int64
	evaluated  atomic.Uint64
	failures   atomic.Uint64
	dropped    atomic.Uint64
}

func newSessionCoordinator(analyzer *themis.GuardrailAnalyzer, management *themis.HTTPEvidenceSink, debounce time.Duration) *sessionCoordinator {
	if debounce <= 0 {
		debounce = defaultSessionDebounce
	}
	ctx, cancel := context.WithCancel(context.Background())
	coordinator := &sessionCoordinator{
		analyzer: analyzer, management: management, debounce: debounce, maxWait: maxSessionPromptWait,
		sessions: make(map[string]*trackedSession), work: make(chan sessionTurnSnapshot, maxSessionWork),
		done: make(chan struct{}), ctx: ctx, cancel: cancel,
	}
	go coordinator.worker()
	return coordinator
}

func (c *sessionCoordinator) Submit(event themis.Event) {
	if c == nil || event.RedactedText == "" || event.Decision.SessionID == "" || event.Decision.Coverage.SkipEnrichment || event.Decision.Intent != nil && event.Decision.Intent.Origin == "declared" {
		return
	}
	key := event.EndpointID + "\x00" + event.Decision.SessionID
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
		return
	default:
	}
	session := c.sessions[key]
	if session == nil && len(c.sessions) >= maxTrackedSessions {
		c.dropped.Add(1)
		return
	}
	if session != nil && event.Decision.Direction == themis.DirectionOutbound && session.outbound != nil && session.inbound != nil && event.Decision.ID != session.outbound.Decision.ID && event.OccurredAt.After(session.inbound.OccurredAt) {
		c.enqueueLocked(session.snapshot())
		delete(c.sessions, key)
		session = nil
	}
	if session == nil {
		session = &trackedSession{firstActivity: now, lastActivity: now}
		c.sessions[key] = session
		session.timer = time.AfterFunc(c.debounce, func() { c.ready(key) })
	}
	eventCopy := event
	switch event.Decision.Direction {
	case themis.DirectionOutbound:
		if session.outbound == nil || !event.OccurredAt.Before(session.outbound.OccurredAt) {
			session.outbound = &eventCopy
		}
		session.outboundEvents++
	case themis.DirectionInbound:
		// Gemini and Copilot stream cumulative snapshots. Only the longest/latest
		// response is retained instead of sending every partial chunk to the model.
		if session.inbound == nil || len(event.RedactedText) >= len(session.inbound.RedactedText) {
			session.inbound = &eventCopy
		}
		session.inboundEvents++
	default:
		return
	}
	session.findings = mergeFirewallFindings(session.findings, event.Decision.Findings)
	session.lastActivity = now
	session.timer.Reset(c.debounce)
}

func (c *sessionCoordinator) ready(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	session := c.sessions[key]
	if session == nil {
		return
	}
	now := time.Now()
	if remaining := c.debounce - now.Sub(session.lastActivity); remaining > 0 {
		session.timer.Reset(remaining)
		return
	}
	if session.inbound == nil && now.Sub(session.firstActivity) < c.maxWait {
		session.timer.Reset(c.maxWait - now.Sub(session.firstActivity))
		return
	}
	if session.outbound == nil {
		delete(c.sessions, key)
		return
	}
	c.enqueueLocked(session.snapshot())
	delete(c.sessions, key)
}

func (c *sessionCoordinator) enqueueLocked(snapshot sessionTurnSnapshot) {
	select {
	case c.work <- snapshot:
		c.queued.Add(1)
	default:
		c.dropped.Add(1)
	}
}

func (c *sessionCoordinator) worker() {
	for {
		select {
		case <-c.done:
			return
		case snapshot := <-c.work:
			c.queued.Add(-1)
			c.evaluate(snapshot)
		}
	}
}

func (c *sessionCoordinator) evaluate(snapshot sessionTurnSnapshot) {
	outbound := snapshot.outbound
	flow := themis.Flow{
		ID: outbound.Decision.ID, SessionID: outbound.Decision.SessionID,
		Transport: outbound.Decision.Transport, Direction: outbound.Decision.Direction,
		Host: outbound.Decision.Host, Text: outbound.RedactedText, ToolMethod: outbound.Decision.ToolMethod,
		ServiceName: outbound.Decision.Attribution.ServiceName, IdentitySource: outbound.Decision.Attribution.IdentitySource,
		EvidenceFindings: snapshot.findings, PolicyHash: outbound.PolicyHash,
	}
	flow.Turn = &themis.ConversationTurn{
		OutboundText: outbound.RedactedText, Complete: snapshot.complete,
		OutboundEvents: snapshot.outboundEvents, InboundEvents: snapshot.inboundEvents,
	}
	// Response presence establishes turn completion and event correlation. Intent
	// inference uses the user's task, not the generated response body; response
	// content remains available separately as redacted evidence.
	analysis, err := c.analyzer.Analyze(c.ctx, flow, outbound.Decision.Attribution)
	if err != nil {
		c.failures.Add(1)
		outbound.Decision.Findings = mergeFirewallFindings(outbound.Decision.Findings, []themis.Finding{{Source: "ai_guardrail", Kind: "analyzer_unavailable", Severity: "low", Action: "observe", Description: "Session-level semantic evaluation did not complete"}})
		outbound.Decision.Coverage.Note = "Server-side session-level semantic evaluation failed"
		c.record(outbound)
		return
	}
	outbound.Decision.Intent = analysis.Intent
	outbound.Decision.Findings = mergeFirewallFindings(outbound.Decision.Findings, analysis.Findings)
	outbound.Decision.Coverage.Note = "Session-level semantic shadow evaluation completed"
	c.record(outbound)
	if snapshot.inbound != nil {
		inbound := *snapshot.inbound
		inbound.Decision.Intent = analysis.Intent
		inbound.Decision.Findings = mergeFirewallFindings(inbound.Decision.Findings, analysis.Findings)
		inbound.Decision.Coverage.Note = "Session-level semantic shadow evaluation completed"
		c.record(inbound)
	}
	c.evaluated.Add(1)
}

func (c *sessionCoordinator) record(event themis.Event) {
	if c.management == nil {
		return
	}
	ctx, cancel := context.WithTimeout(c.ctx, 30*time.Second)
	defer cancel()
	if err := c.management.Record(ctx, event); err != nil {
		c.failures.Add(1)
	}
}

func (c *sessionCoordinator) Stats() (pending int, queued int64, evaluated uint64, failures uint64, dropped uint64) {
	if c == nil {
		return 0, 0, 0, 0, 0
	}
	c.mu.Lock()
	pending = len(c.sessions)
	c.mu.Unlock()
	return pending, c.queued.Load(), c.evaluated.Load(), c.failures.Load(), c.dropped.Load()
}

func (c *sessionCoordinator) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		close(c.done)
		c.cancel()
		c.mu.Lock()
		for key, session := range c.sessions {
			session.timer.Stop()
			delete(c.sessions, key)
		}
		c.mu.Unlock()
	})
}
