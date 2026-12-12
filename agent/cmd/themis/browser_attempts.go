package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

const (
	browserMaxAttempts = 32
	browserMaxBuffered = 512 * 1024 * 1024
	browserAttemptTTL  = 15 * time.Minute
)

type CompletedAttempt struct {
	Message   browserproto.Message
	Content   []byte
	StartedAt time.Time
	EndedAt   time.Time
}

type browserAttempt struct {
	start        browserproto.Message
	chunks       [][]byte
	received     int
	startedAt    time.Time
	lastSeen     time.Time
	completed    *CompletedAttempt
	lastResponse browserproto.Response
}

type browserAttemptStore struct {
	mu       sync.Mutex
	attempts map[string]*browserAttempt
	buffered int
	now      func() time.Time
}

func newBrowserAttemptStore() *browserAttemptStore {
	return &browserAttemptStore{attempts: make(map[string]*browserAttempt), now: time.Now}
}

func (s *browserAttemptStore) Apply(_ context.Context, message browserproto.Message) browserproto.Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	response := browserproto.Response{SchemaVersion: 1, AttemptID: message.AttemptID, ArtifactID: message.ArtifactID, Status: browserproto.StatusObserved, ReasonCode: "ok"}
	if err := browserproto.ValidateMessage(message); err != nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		return response
	}
	now := s.now()
	for id, attempt := range s.attempts {
		if now.Sub(attempt.lastSeen) > browserAttemptTTL {
			s.buffered -= attempt.received
			delete(s.attempts, id)
		}
	}
	attempt := s.attempts[message.AttemptID]
	if message.Type == "start" {
		if attempt != nil {
			if attempt.start != message {
				response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
				return response
			}
			return attempt.lastResponse
		}
		if len(s.attempts) >= browserMaxAttempts {
			response.Status, response.ReasonCode = browserproto.StatusIncomplete, "over_budget"
			return response
		}
		attempt = &browserAttempt{start: message, startedAt: now, lastSeen: now}
		attempt.lastResponse = response
		s.attempts[message.AttemptID] = attempt
		return response
	}
	if attempt == nil {
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "invalid_stream"
		return response
	}
	if message.Type == "complete" && attempt.completed != nil {
		if attempt.completed.Message.ContentSHA256 != message.ContentSHA256 {
			return s.failAttempt(message.AttemptID, attempt, response, "invalid_stream")
		}
		return attempt.lastResponse
	}
	if attempt.completed != nil || !sameBrowserAttemptMetadata(attempt.start, message) {
		return s.failAttempt(message.AttemptID, attempt, response, "invalid_stream")
	}
	attempt.lastSeen = now
	switch message.Type {
	case "abort":
		s.buffered -= attempt.received
		delete(s.attempts, message.AttemptID)
		response.Status, response.ReasonCode = browserproto.StatusIncomplete, "cancelled"
	case "chunk":
		chunk, err := browserproto.DecodeChunk(message)
		if err != nil || message.Sequence != len(attempt.chunks) {
			return s.failAttempt(message.AttemptID, attempt, response, "invalid_stream")
		}
		if s.buffered+len(chunk) > browserMaxBuffered || attempt.received+len(chunk) > message.DeclaredSize {
			return s.failAttempt(message.AttemptID, attempt, response, "over_budget")
		}
		attempt.chunks = append(attempt.chunks, append([]byte(nil), chunk...))
		attempt.received += len(chunk)
		s.buffered += len(chunk)
	case "complete":
		if attempt.received != message.DeclaredSize {
			return s.failAttempt(message.AttemptID, attempt, response, "invalid_stream")
		}
		content := make([]byte, 0, attempt.received)
		for _, chunk := range attempt.chunks {
			content = append(content, chunk...)
		}
		sum := sha256.Sum256(content)
		computedDigest := hex.EncodeToString(sum[:])
		if computedDigest != message.ContentSHA256 {
			if agentLog != nil {
				agentLog.Info("browser_digest_mismatch", "Browser content digest mismatch", map[string]any{"component": "browser_sensor", "attempt_id": message.AttemptID, "declared_sha256": message.ContentSHA256, "computed_sha256": computedDigest, "received_bytes": len(content)})
			}
			return s.failAttempt(message.AttemptID, attempt, response, "digest_mismatch")
		}
		attempt.completed = &CompletedAttempt{Message: message, Content: content, StartedAt: attempt.startedAt, EndedAt: now}
		attempt.chunks = nil
		attempt.received = len(content)
	}
	attempt.lastResponse = response
	return response
}

func sameBrowserAttemptMetadata(start, next browserproto.Message) bool {
	return start.AttemptID == next.AttemptID && start.ArtifactID == next.ArtifactID && start.Provider == next.Provider && start.Action == next.Action && start.ArtifactKind == next.ArtifactKind && start.ExtensionVersion == next.ExtensionVersion && start.MediaType == next.MediaType && start.DeclaredSize == next.DeclaredSize
}

func (s *browserAttemptStore) failAttempt(id string, attempt *browserAttempt, response browserproto.Response, reason string) browserproto.Response {
	if attempt != nil {
		s.buffered -= attempt.received
		delete(s.attempts, id)
	}
	response.Status, response.ReasonCode = browserproto.StatusIncomplete, reason
	return response
}

func (s *browserAttemptStore) TakeCompleted(attemptID string) (CompletedAttempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.attempts[attemptID]
	if attempt == nil || attempt.completed == nil || attempt.completed.Content == nil {
		return CompletedAttempt{}, false
	}
	result := *attempt.completed
	s.buffered -= len(result.Content)
	attempt.received = 0
	attempt.completed.Content = nil
	return result, true
}
