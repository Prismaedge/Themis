// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPEvidenceSinkDefaultOutputRemainsLegacy(t *testing.T) {
	var payload map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	sink := &HTTPEvidenceSink{URL: server.URL, Client: server.Client()}
	if err := sink.Record(context.Background(), validEnvelopeEvent()); err != nil {
		t.Fatal(err)
	}
	if _, exists := payload["schema_version"]; exists {
		t.Fatal("default sink changed legacy event output")
	}
}

func TestHTTPEvidenceSinkOptInV2Envelope(t *testing.T) {
	var payload map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer envelope-test-token" {
			t.Error("sink authorization was not preserved")
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	sink := &HTTPEvidenceSink{URL: server.URL, BearerToken: "envelope-test-token", Client: server.Client(), Envelope: func(event Event) (any, error) {
		return NewSecurityEventV2(event, validEnvelopeMetadata())
	}}
	if err := sink.Record(context.Background(), validEnvelopeEvent()); err != nil {
		t.Fatal(err)
	}
	if payload["schema_version"] != SecurityEventSchemaV2 || payload["producer"] == nil || payload["field_meta"] == nil {
		t.Fatalf("opt-in v2 payload = %#v", payload)
	}
}

func TestHTTPEvidenceSinkEnvelopeErrorSendsNothing(t *testing.T) {
	called := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	sink := &HTTPEvidenceSink{URL: server.URL, Client: server.Client(), Envelope: func(Event) (any, error) {
		return nil, errors.New("synthetic envelope failure")
	}}
	if err := sink.Record(context.Background(), validEnvelopeEvent()); err == nil {
		t.Fatal("envelope error was ignored")
	}
	if called {
		t.Fatal("request was sent after envelope decoration failed")
	}
}
