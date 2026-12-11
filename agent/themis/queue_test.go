// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type flakySink struct {
	failures int
	events   []Event
}

func (s *flakySink) Name() string { return "flaky" }
func (s *flakySink) Record(_ context.Context, event Event) error {
	if s.failures > 0 {
		s.failures--
		return errors.New("offline")
	}
	s.events = append(s.events, event)
	return nil
}

func TestOfflineQueueBuffersAndFlushes(t *testing.T) {
	t.Setenv("THEMIS_QUEUE_DIR", t.TempDir())
	underlying := &flakySink{failures: 1}
	sink, err := WithOfflineQueue(underlying)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.(interface{ Close() error }).Close()
	if err := sink.Record(context.Background(), Event{EventID: "queued"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(os.Getenv("THEMIS_QUEUE_DIR"), "flaky.jsonl")
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		t.Fatalf("queued event not persisted: %v", err)
	}
	if err := sink.Record(context.Background(), Event{EventID: "online"}); err != nil {
		t.Fatal(err)
	}
	if len(underlying.events) != 2 {
		t.Fatalf("delivered events = %d, want 2", len(underlying.events))
	}
	info, err = os.Stat(path)
	if err != nil || info.Size() != 0 {
		t.Fatalf("queue not drained: %v size=%d", err, info.Size())
	}
}
