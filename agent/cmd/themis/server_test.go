// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestInspectionServerPauseAndHealth(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	local := newLocalInspectionServer("127.0.0.1:0", engine, &agentFlags{managementURL: "http://127.0.0.1:8787/api/events"})

	health := httptest.NewRecorder()
	local.server.Handler.ServeHTTP(health, httptest.NewRequest(http.MethodGet, "/health", nil))
	if health.Code != http.StatusOK {
		t.Fatalf("health status = %d", health.Code)
	}
	var healthBody map[string]any
	if err := json.Unmarshal(health.Body.Bytes(), &healthBody); err != nil {
		t.Fatal(err)
	}
	if healthBody["status"] != "ok" || healthBody["version"] != agentVersion || healthBody["policy_hash"] == "" {
		t.Fatalf("unexpected health response: %+v", healthBody)
	}

	local.SetPaused(true)
	pausedHealth := httptest.NewRecorder()
	local.server.Handler.ServeHTTP(pausedHealth, httptest.NewRequest(http.MethodGet, "/health", nil))
	if !bytes.Contains(pausedHealth.Body.Bytes(), []byte(`"status":"paused"`)) {
		t.Fatalf("paused health response = %s", pausedHealth.Body.String())
	}

	flow := []byte(`{"transport":"http","direction":"outbound","host":"gemini.google.com","text":"benign"}`)
	paused := httptest.NewRecorder()
	local.server.Handler.ServeHTTP(paused, httptest.NewRequest(http.MethodPost, "/v1/inspect", bytes.NewReader(flow)))
	if paused.Code != http.StatusServiceUnavailable || !bytes.Contains(paused.Body.Bytes(), []byte("agent paused")) {
		t.Fatalf("paused inspection response = %d %s", paused.Code, paused.Body.String())
	}

	local.SetPaused(false)
	resumed := httptest.NewRecorder()
	local.server.Handler.ServeHTTP(resumed, httptest.NewRequest(http.MethodPost, "/v1/inspect", bytes.NewReader(flow)))
	if resumed.Code != http.StatusOK {
		t.Fatalf("resumed inspection response = %d %s", resumed.Code, resumed.Body.String())
	}
}
