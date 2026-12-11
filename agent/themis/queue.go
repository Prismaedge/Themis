// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const defaultOfflineQueueLimit = 250 << 20

type offlineSink struct {
	sink   EvidenceSink
	path   string
	limit  int64
	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// WithOfflineQueue adds a bounded persistent queue that activates when the
// underlying evidence destination is unavailable.
func WithOfflineQueue(sink EvidenceSink) (EvidenceSink, error) {
	if os.Getenv("THEMIS_DISABLE_QUEUE") == "1" {
		return sink, nil
	}
	root := os.Getenv("THEMIS_QUEUE_DIR")
	if root == "" {
		root = os.Getenv("ProgramData")
		if root == "" {
			root = os.TempDir()
		}
		root = filepath.Join(root, "Themis", "queue")
	}
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			return r
		}
		return '_'
	}, sink.Name())
	path := filepath.Join(root, name+".jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create offline queue: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open offline queue: %w", err)
	}
	_ = file.Close()
	ctx, cancel := context.WithCancel(context.Background())
	buffered := &offlineSink{sink: sink, path: path, limit: defaultOfflineQueueLimit, cancel: cancel, done: make(chan struct{})}
	go buffered.retryLoop(ctx)
	return buffered, nil
}

func (s *offlineSink) Name() string { return s.sink.Name() }

func (s *offlineSink) Record(ctx context.Context, event Event) error {
	if err := s.sink.Record(ctx, event); err == nil {
		s.mu.Lock()
		_ = s.flushLocked(context.Background())
		s.mu.Unlock()
		return nil
	} else {
		if enqueueErr := s.enqueue(event); enqueueErr != nil {
			return errors.Join(err, enqueueErr)
		}
		return nil
	}
}

func (s *offlineSink) enqueue(event Event) error {
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode offline event: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	file, err := os.OpenFile(s.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(append(data, '\n'))
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return s.enforceLimitLocked()
}

func (s *offlineSink) enforceLimitLocked() error {
	info, err := os.Stat(s.path)
	if err != nil || info.Size() <= s.limit {
		return err
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	lines := bytes.Split(data, []byte{'\n'})
	start := 0
	for start < len(lines)-1 && len(bytes.Join(lines[start:], []byte{'\n'})) > int(s.limit) {
		start++
	}
	return os.WriteFile(s.path, bytes.Join(lines[start:], []byte{'\n'}), 0o600)
}

func (s *offlineSink) flushLocked(ctx context.Context) error {
	file, err := os.Open(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var lines []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if scanner.Text() != "" {
			lines = append(lines, scanner.Text())
		}
	}
	readErr := scanner.Err()
	_ = file.Close()
	if readErr != nil {
		return readErr
	}
	for index, line := range lines {
		var event Event
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			return fmt.Errorf("decode queued event: %w", err)
		}
		if err := s.sink.Record(ctx, event); err != nil {
			remaining := strings.Join(lines[index:], "\n") + "\n"
			return errors.Join(err, os.WriteFile(s.path, []byte(remaining), 0o600))
		}
	}
	return os.WriteFile(s.path, nil, 0o600)
}

func (s *offlineSink) retryLoop(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.mu.Lock()
			_ = s.flushLocked(ctx)
			s.mu.Unlock()
		case <-ctx.Done():
			return
		}
	}
}

func (s *offlineSink) Close() error {
	s.cancel()
	<-s.done
	return nil
}
