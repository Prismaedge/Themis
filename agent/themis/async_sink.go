// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"errors"
	"sync"
	"time"
)

// AsyncEvidenceSink decouples server-side enrichment from the mediation hot
// path. The bound is deliberate: overload is reported instead of growing
// memory or delaying a browser while Presidio/Guardrail analyzes a message.
type AsyncEvidenceSink struct {
	name    string
	sink    EvidenceSink
	queue   chan Event
	done    chan struct{}
	close   sync.Once
	mu      sync.RWMutex
	onError func(error)
	dropped func(Event)
}

func WithAsyncEvidenceSink(sink EvidenceSink, capacity int, onError func(error), dropped func(Event)) *AsyncEvidenceSink {
	if capacity < 1 {
		capacity = 2048
	}
	a := &AsyncEvidenceSink{name: sink.Name(), sink: sink, queue: make(chan Event, capacity), done: make(chan struct{}), onError: onError, dropped: dropped}
	go a.worker()
	return a
}

func (a *AsyncEvidenceSink) Name() string { return a.name }

func (a *AsyncEvidenceSink) Record(_ context.Context, event Event) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	select {
	case <-a.done:
		return errors.New("evidence queue is closed")
	default:
	}
	select {
	case a.queue <- event:
		return nil
	default:
		if a.dropped != nil {
			a.dropped(event)
		}
		if event.RedactedText == "" && len(event.Decision.Findings) == 0 && event.Decision.Verdict == VerdictAllow {
			return nil
		}
		return errors.New("evidence queue is full")
	}
}

func (a *AsyncEvidenceSink) worker() {
	for event := range a.queue {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := a.sink.Record(ctx, event)
		cancel()
		if err != nil && a.onError != nil {
			a.onError(err)
		}
	}
}

func (a *AsyncEvidenceSink) Close() error {
	a.close.Do(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		close(a.done)
		close(a.queue)
	})
	return nil
}
