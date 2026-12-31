// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package urlevidence

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

type evidenceRequest struct {
	URL          string `json:"url"`
	MaxHTMLBytes int    `json:"max_html_bytes,omitempty"`
}

func writeEvidenceJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func NewHandler(token string) (http.Handler, error) {
	if len(token) < 16 || len(token) > 256 {
		return nil, errors.New("a 16–256 character evidence token is required")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeEvidenceJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "themis-url-evidence"})
	})
	mux.HandleFunc("POST /v1/evidence", func(w http.ResponseWriter, request *http.Request) {
		expected := "Bearer " + token
		actual := request.Header.Get("Authorization")
		if len(actual) != len(expected) || subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
			writeEvidenceJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		defer request.Body.Close()
		var input evidenceRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || input.URL == "" || len(input.URL) > 2048 {
			writeEvidenceJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid evidence request"})
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeEvidenceJSON(w, http.StatusBadRequest, map[string]string{"error": "multiple JSON values are not accepted"})
			return
		}
		limit, err := normalizeHTMLLimit(input.MaxHTMLBytes)
		if err != nil {
			writeEvidenceJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid evidence request"})
			return
		}
		evidence, err := FetchWithLimit(request.Context(), input.URL, limit)
		if err != nil {
			status := http.StatusBadGateway
			switch {
			case strings.Contains(err.Error(), "blocked_destination"):
				status = http.StatusBadRequest
			case strings.Contains(err.Error(), "fetch_forbidden"):
				status = http.StatusForbidden
			case strings.Contains(err.Error(), "timeout"):
				status = http.StatusGatewayTimeout
			case strings.Contains(err.Error(), "too_large"), strings.Contains(err.Error(), "unsupported_content"):
				status = http.StatusUnprocessableEntity
			}
			writeEvidenceJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeEvidenceJSON(w, http.StatusOK, evidence)
	})
	return mux, nil
}
