// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

type sinkTraceState string

const (
	traceReady     sinkTraceState = "Ready"
	traceDecorated sinkTraceState = "Decorated"
	traceSending   sinkTraceState = "Sending"
	traceFailed    sinkTraceState = "Failed"
	traceComplete  sinkTraceState = "Complete"
)

type sinkTraceSnapshot struct {
	State       sinkTraceState
	Decorations int
	Sends       int
}

type sinkTraceRecorder struct {
	mu        sync.Mutex
	snapshots []sinkTraceSnapshot
}

func newSinkTraceRecorder() *sinkTraceRecorder {
	return &sinkTraceRecorder{snapshots: []sinkTraceSnapshot{{State: traceReady}}}
}

func (recorder *sinkTraceRecorder) record(state sinkTraceState, decorations, sends int) {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	recorder.snapshots = append(recorder.snapshots, sinkTraceSnapshot{State: state, Decorations: decorations, Sends: sends})
}

func (recorder *sinkTraceRecorder) reset() {
	recorder.record(traceReady, 0, 0)
}

func (recorder *sinkTraceRecorder) values() []sinkTraceSnapshot {
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	return append([]sinkTraceSnapshot(nil), recorder.snapshots...)
}

func validateSinkModelTrace(states []sinkTraceSnapshot) error {
	if len(states) == 0 || states[0].State != traceReady {
		return errors.New("sink trace must begin in Ready")
	}
	allowed := map[sinkTraceState]map[sinkTraceState]bool{
		traceReady:     {traceDecorated: true, traceFailed: true},
		traceDecorated: {traceSending: true},
		traceSending:   {traceComplete: true},
		traceFailed:    {traceReady: true},
		traceComplete:  {traceReady: true},
	}
	for index, state := range states {
		if state.Decorations < 0 || state.Decorations > 1 || state.Sends < 0 || state.Sends > 1 {
			return fmt.Errorf("invalid trace counts at index %d", index)
		}
		if state.State == traceFailed && state.Sends != 0 {
			return errors.New("decorator failure reached HTTP send")
		}
		if state.Sends > state.Decorations {
			return errors.New("HTTP send exceeded decoration count")
		}
		if index > 0 && !allowed[states[index-1].State][state.State] {
			return fmt.Errorf("invalid transition %s -> %s", states[index-1].State, state.State)
		}
	}
	return nil
}

func TestSinkModelTraceSuccessFailureAndReset(t *testing.T) {
	recorder := newSinkTraceRecorder()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		recorder.record(traceSending, 1, 1)
		writer.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	sink := &HTTPEvidenceSink{URL: server.URL, Client: server.Client()}
	succeed := func(Event) (any, error) {
		recorder.record(traceDecorated, 1, 1)
		return map[string]any{"synthetic": true}, nil
	}
	fail := func(Event) (any, error) {
		recorder.record(traceFailed, 1, 0)
		return nil, errors.New("synthetic failure")
	}
	for _, operation := range []struct {
		envelope func(Event) (any, error)
		fails    bool
	}{
		{succeed, false},
		{fail, true},
		{succeed, false},
	} {
		sink.Envelope = operation.envelope
		err := sink.Record(context.Background(), validEnvelopeEvent())
		if operation.fails && err == nil {
			t.Fatal("expected decorated sink failure")
		}
		if !operation.fails {
			if err != nil {
				t.Fatal(err)
			}
			recorder.record(traceComplete, 1, 1)
		}
		recorder.reset()
	}
	states := recorder.values()
	if err := validateSinkModelTrace(states); err != nil {
		t.Fatalf("Go sink trace violates model: %v", err)
	}
	if len(states) != 11 {
		t.Fatalf("trace states = %d, expected 11", len(states))
	}
	t.Logf("checked %d Go sink trace states against model predicates", len(states))
}

func TestSinkModelTraceRejectsInvalidControl(t *testing.T) {
	if err := validateSinkModelTrace([]sinkTraceSnapshot{{State: traceReady}, {State: traceFailed, Decorations: 1, Sends: 1}}); err == nil {
		t.Fatal("invalid failed/send control trace was accepted")
	}
}
