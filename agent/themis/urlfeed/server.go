// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package urlfeed

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

type verdictRequest struct {
	URL string `json:"url"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func authorizedToken(request *http.Request, token string) bool {
	expected := "Bearer " + token
	actual := request.Header.Get("Authorization")
	return len(actual) == len(expected) && subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1
}

func NewHandler(store *Store, token string) (http.Handler, error) {
	if store == nil || len(token) < 16 || len(token) > 256 {
		return nil, errors.New("a store and a 16–256 character provider token are required")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "themis-url-verdict"})
	})
	mux.HandleFunc("POST /v1/verdict", func(w http.ResponseWriter, request *http.Request) {
		if !authorizedToken(request, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		defer request.Body.Close()
		var input verdictRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 4096))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil || input.URL == "" || len(input.URL) > 2048 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid verdict request"})
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multiple JSON values are not accepted"})
			return
		}
		verdict, err := store.Lookup(request.Context(), input.URL)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid destination URL"})
			return
		}
		writeJSON(w, http.StatusOK, verdict)
	})
	mux.HandleFunc("PUT /v1/reviewed", func(w http.ResponseWriter, request *http.Request) {
		if !authorizedToken(request, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		defer request.Body.Close()
		var input ReviewedSnapshot
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 8<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&input); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid reviewed snapshot"})
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multiple JSON values are not accepted"})
			return
		}
		result, err := store.ReplaceReviewed(request.Context(), input)
		if errors.Is(err, ErrReviewedStaleRevision) || errors.Is(err, ErrReviewedRevisionConflict) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reviewed snapshot validation failed"})
			return
		}
		writeJSON(w, http.StatusOK, result)
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, request *http.Request) {
		if !authorizedToken(request, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		status, err := store.Status(request.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "status unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sources": status})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, request *http.Request) {
		if !authorizedToken(request, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		config, err := store.GetControl(request.Context())
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "configuration unavailable"})
			return
		}
		writeJSON(w, http.StatusOK, config)
	})
	mux.HandleFunc("PUT /v1/config", func(w http.ResponseWriter, request *http.Request) {
		if !authorizedToken(request, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		defer request.Body.Close()
		var config ControlConfig
		decoder := json.NewDecoder(http.MaxBytesReader(w, request.Body, 32768))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&config); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid feed configuration"})
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multiple JSON values are not accepted"})
			return
		}
		if err := store.SetControl(request.Context(), config); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "feed configuration validation failed"})
			return
		}
		writeJSON(w, http.StatusOK, config)
	})
	return mux, nil
}
