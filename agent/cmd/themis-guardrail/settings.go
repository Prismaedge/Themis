// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func loadSemanticSettings(endpoint, token string, model *themis.SemanticModel) error {
	request, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := (&http.Client{Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("management Guardrail settings request failed")
	}
	var settings themis.SemanticSettings
	if err := json.NewDecoder(io.LimitReader(response.Body, 16*1024)).Decode(&settings); err != nil {
		return err
	}
	return model.Configure(settings)
}

func (s *guardrailService) getSemanticConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.semantic.CurrentSettings())
}

func (s *guardrailService) updateSemanticConfig(w http.ResponseWriter, r *http.Request) {
	defer r.Body.Close()
	var settings themis.SemanticSettings
	decoder := json.NewDecoder(io.LimitReader(r.Body, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&settings); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Guardrail settings"})
		return
	}
	if err := s.semantic.Configure(settings); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, s.semantic.CurrentSettings())
}
