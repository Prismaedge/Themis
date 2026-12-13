// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

type localInspectionServer struct {
	engine        *themis.Engine
	server        *http.Server
	managementURL string
	browser       http.Handler
	paused        atomic.Bool
}

func newLocalInspectionServer(listen string, engine *themis.Engine, opts *agentFlags) *localInspectionServer {
	local := &localInspectionServer{engine: engine, managementURL: opts.managementURL}
	local.browser = newBrowserObservationHandler(engine, local)
	webPolicy := newWebPolicyHandler(engine, local)
	mux := http.NewServeMux()
	webPolicyRoutes(mux, webPolicy)
	mux.Handle("POST /v1/browser/observations", local.browser)
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		status := "ok"
		browserStatus := "available"
		if apiTokenFromEnvironment() == "" {
			browserStatus = "unavailable"
		}
		if local.Paused() {
			status = "paused"
			browserStatus = "paused"
		}
		service := "themis-agent"
		if opts.gatewayMode {
			service = "themis-gateway"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": status, "service": service, "version": agentVersion,
			"policy_hash": engine.PolicyHash(), "management_server": local.managementURL,
			"gateway_proxy": opts.gatewayProxy, "local_mediation": opts.browserListen != "" && opts.gatewayProxy == "",
			"numbat": numbatSensorHealth(), "browser_sensor": browserStatus,
		})
	})
	mux.HandleFunc("POST /v1/inspect", func(w http.ResponseWriter, r *http.Request) {
		apiToken := apiTokenFromEnvironment()
		if apiToken != "" && r.Header.Get("Authorization") != "Bearer "+apiToken {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		if local.Paused() {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "agent paused", "code": "agent_paused"})
			return
		}
		defer r.Body.Close()
		var flow themis.Flow
		decoder := json.NewDecoder(io.LimitReader(r.Body, maxRequestBody))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&flow); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid flow JSON"})
			return
		}
		decision, err := engine.Inspect(r.Context(), flow)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, decision)
	})
	local.server = &http.Server{
		Addr: listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second,
	}
	return local
}

func (s *localInspectionServer) Start() error {
	if err := s.server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func (s *localInspectionServer) Shutdown(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

func (s *localInspectionServer) Paused() bool {
	return s.paused.Load()
}

func (s *localInspectionServer) SetPaused(paused bool) {
	s.paused.Store(paused)
}
