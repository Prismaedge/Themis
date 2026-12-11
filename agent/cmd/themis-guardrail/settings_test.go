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

func TestGuardrailSettingsEndpointAndRecovery(t *testing.T) {
	model := &themis.SemanticModel{}
	service := &guardrailService{semantic: model, token: "test-token"}
	settings := themis.DefaultSemanticSettings()
	settings.Temperature = 0.2
	settings.Threads = 2
	settings.FindingConfidence = 0.75
	body, _ := json.Marshal(settings)
	request := httptest.NewRequest(http.MethodPut, "/api/guardrail/config", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer test-token")
	response := httptest.NewRecorder()
	service.authorized(service.updateSemanticConfig)(response, request)
	if response.Code != http.StatusOK || model.CurrentSettings().Threads != 2 || model.CurrentSettings().FindingConfidence != 0.75 {
		t.Fatalf("settings update = %d, %+v", response.Code, model.CurrentSettings())
	}

	invalid := httptest.NewRequest(http.MethodPut, "/api/guardrail/config", bytes.NewBufferString(`{"threads":32}`))
	invalid.Header.Set("Authorization", "Bearer test-token")
	rejected := httptest.NewRecorder()
	service.authorized(service.updateSemanticConfig)(rejected, invalid)
	if rejected.Code != http.StatusBadRequest || model.CurrentSettings().Threads != 2 {
		t.Fatalf("invalid settings changed configuration: %d, %+v", rejected.Code, model.CurrentSettings())
	}
	unauthorized := httptest.NewRecorder()
	service.authorized(service.getSemanticConfig)(unauthorized, httptest.NewRequest(http.MethodGet, "/api/guardrail/config", nil))
	if unauthorized.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized settings status = %d", unauthorized.Code)
	}

	recovery := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(settings)
	}))
	defer recovery.Close()
	recovered := &themis.SemanticModel{}
	if err := loadSemanticSettings(recovery.URL, "test-token", recovered); err != nil {
		t.Fatal(err)
	}
	if recovered.CurrentSettings().Threads != 2 || recovered.CurrentSettings().Temperature != 0.2 {
		t.Fatalf("recovered settings = %+v", recovered.CurrentSettings())
	}
}
