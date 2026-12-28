// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestPropertyHTTPEvidenceSinkLegacyWireAndImmutability(t *testing.T) {
	for iteration := 0; iteration < 100; iteration++ {
		random := propertyRand(int64(3000 + iteration))
		event := canonicalEvent(random, iteration)
		snapshot := propertyEventSnapshot(event)
		var requests atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			requests.Add(1)
			if request.Method != http.MethodPost || request.Header.Get("Content-Type") != "application/json" || request.Header.Get("Authorization") != "Bearer property-token" {
				t.Error("legacy sink request headers or method changed")
			}
			body, err := io.ReadAll(request.Body)
			if err != nil {
				t.Error(err)
			}
			expected, err := json.Marshal(event)
			if err != nil {
				t.Error(err)
			}
			if !bytes.Equal(body, expected) {
				t.Error("nil decorator changed legacy event JSON")
			}
			var payload map[string]any
			if err := json.Unmarshal(body, &payload); err != nil {
				t.Error(err)
			}
			if _, exists := payload["schema_version"]; exists {
				t.Error("nil decorator added an envelope version")
			}
			writer.WriteHeader(http.StatusOK)
		}))
		sink := &HTTPEvidenceSink{URL: server.URL, Client: server.Client(), BearerToken: "property-token"}
		err := sink.Record(context.Background(), event)
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if requests.Load() != 1 || !reflect.DeepEqual(event, snapshot) {
			t.Fatalf("legacy sink request count or input immutability failed at iteration %d", iteration)
		}
	}
}

func TestPropertyHTTPEvidenceSinkDecoratorReplacement(t *testing.T) {
	for iteration := 0; iteration < 100; iteration++ {
		random := propertyRand(int64(4000 + iteration))
		event := canonicalEvent(random, iteration)
		snapshot := propertyEventSnapshot(event)
		var requests, decorations atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			requests.Add(1)
			if request.Header.Get("Authorization") != "Bearer property-token" || request.Header.Get("Content-Type") != "application/json" {
				t.Error("decorated sink headers changed")
			}
			var payload map[string]any
			if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
				t.Error(err)
			}
			if payload["schema_version"] != SecurityEventSchemaV2 || payload["payload_kind"] != "synthetic" || payload["iteration"] != float64(iteration) {
				t.Errorf("decorator payload was not preserved: %#v", payload)
			}
			if _, exists := payload["event_id"]; exists {
				t.Error("decorator payload did not replace the legacy event")
			}
			writer.WriteHeader(http.StatusOK)
		}))
		sink := &HTTPEvidenceSink{URL: server.URL, Client: server.Client(), BearerToken: "property-token", Envelope: func(Event) (any, error) {
			decorations.Add(1)
			return map[string]any{"schema_version": SecurityEventSchemaV2, "payload_kind": "synthetic", "iteration": iteration}, nil
		}}
		err := sink.Record(context.Background(), event)
		server.Close()
		if err != nil {
			t.Fatal(err)
		}
		if decorations.Load() != 1 || requests.Load() != 1 || !reflect.DeepEqual(event, snapshot) {
			t.Fatalf("decorated sink call counts or immutability failed at iteration %d", iteration)
		}
	}
}

func TestPropertyHTTPEvidenceSinkDecoratorErrorsArePrivateAndAtomic(t *testing.T) {
	for iteration := 0; iteration < 100; iteration++ {
		random := propertyRand(int64(5000 + iteration))
		event := canonicalEvent(random, iteration)
		canary := fmt.Sprintf("SINK-SECRET-%03d", iteration)
		event.RedactedText = canary
		snapshot := propertyEventSnapshot(event)
		var requests, decorations atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			writer.WriteHeader(http.StatusOK)
		}))
		sink := &HTTPEvidenceSink{URL: server.URL, Client: server.Client(), Envelope: func(Event) (any, error) {
			decorations.Add(1)
			return nil, errors.New("synthetic decorator failure " + canary)
		}}
		err := sink.Record(context.Background(), event)
		server.Close()
		if err == nil || err.Error() != "evidence envelope creation failed" || strings.Contains(err.Error(), canary) {
			t.Fatalf("unsafe decorator error at iteration %d: %v", iteration, err)
		}
		if decorations.Load() != 1 || requests.Load() != 0 || !reflect.DeepEqual(event, snapshot) {
			t.Fatalf("decorator failure was not atomic at iteration %d", iteration)
		}
	}
}

func TestPropertyHTTPEvidenceSinkHTTPErrorDoesNotLeakBody(t *testing.T) {
	for iteration := 0; iteration < 25; iteration++ {
		canary := fmt.Sprintf("SINK-RESPONSE-SECRET-%02d", iteration)
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusInternalServerError)
			_, _ = writer.Write([]byte(canary))
		}))
		event := canonicalEvent(propertyRand(int64(6000+iteration)), iteration)
		sink := &HTTPEvidenceSink{URL: server.URL, Client: server.Client()}
		err := sink.Record(context.Background(), event)
		server.Close()
		if err == nil || strings.Contains(err.Error(), canary) {
			t.Fatalf("HTTP response canary leaked at iteration %d: %v", iteration, err)
		}
	}
}
