// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Prismaedge/Atlas/agent/atlas"
	"github.com/Prismaedge/Atlas/agent/internal/cli"
)

const maxRequestBody = 1 << 20

func main() {
	if err := run(os.Args[1:]); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "atlas:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "inspect":
		return inspect(args[1:])
	case "serve":
		return serve(args[1:])
	case "run", "mcp":
		os.Args = append([]string{"pipelock"}, args...)
		return cli.Execute()
	case "version":
		_, _ = fmt.Fprintln(os.Stdout, "Atlas endpoint agent v0.1.0")
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	_, _ = fmt.Fprintln(os.Stdout, `Atlas Windows endpoint agent

  atlas serve   Start the local inspection API
  atlas inspect Read one Flow JSON object from stdin
  atlas run     Start mediated HTTP/WebSocket proxy (Pipelock core)
  atlas mcp     Start mediated MCP proxy (Pipelock core)
  atlas version Print the agent version`)
}

type agentFlags struct {
	mode           string
	rulesDir       string
	presidioURL    string
	guardrailURL   string
	firewallURL    string
	managementURL  string
	failClosed     bool
	includeContent bool
	approved       string
}

func addAgentFlags(fs *flag.FlagSet) *agentFlags {
	opts := &agentFlags{}
	fs.StringVar(&opts.mode, "mode", "balanced", "Policy mode: balanced, strict, or audit")
	fs.StringVar(&opts.rulesDir, "rules", "", "Directory containing signed Pipelock rule bundles")
	fs.StringVar(&opts.presidioURL, "presidio-url", "", "Presidio Analyzer base URL")
	fs.StringVar(&opts.guardrailURL, "guardrail-url", "", "AI Guardrail evaluation endpoint")
	fs.StringVar(&opts.firewallURL, "firewall-url", "", "AI Firewall event ingestion endpoint")
	fs.StringVar(&opts.managementURL, "management-url", "", "Atlas Management event ingestion endpoint")
	fs.BoolVar(&opts.failClosed, "fail-closed", false, "Block when an external analyzer is unavailable")
	fs.BoolVar(&opts.includeContent, "include-redacted-content", false, "Export redacted conversation content")
	fs.StringVar(&opts.approved, "approved-providers", "", "Comma-separated approved AI providers")
	return opts
}

func newEngine(opts *agentFlags) (*atlas.Engine, error) {
	hostname, _ := os.Hostname()
	engineOpts := atlas.Options{
		Mode: opts.mode, RulesDir: opts.rulesDir, EndpointID: hostname,
		FailClosed: opts.failClosed, IncludeRedactedContent: opts.includeContent,
	}
	for _, provider := range strings.Split(opts.approved, ",") {
		if provider = strings.TrimSpace(provider); provider != "" {
			engineOpts.ApprovedProviders = append(engineOpts.ApprovedProviders, provider)
		}
	}
	if opts.presidioURL != "" {
		engineOpts.Analyzers = append(engineOpts.Analyzers, &atlas.PresidioAnalyzer{AnalyzerURL: opts.presidioURL, BearerToken: os.Getenv("ATLAS_PRESIDIO_TOKEN")})
	}
	if opts.guardrailURL != "" {
		engineOpts.Analyzers = append(engineOpts.Analyzers, &atlas.GuardrailAnalyzer{URL: opts.guardrailURL, BearerToken: os.Getenv("ATLAS_GUARDRAIL_TOKEN")})
	}
	if opts.firewallURL != "" {
		engineOpts.Sinks = append(engineOpts.Sinks, &atlas.HTTPEvidenceSink{SinkName: "ai_firewall", URL: opts.firewallURL, BearerToken: os.Getenv("ATLAS_FIREWALL_TOKEN")})
	}
	if opts.managementURL != "" {
		engineOpts.Sinks = append(engineOpts.Sinks, &atlas.HTTPEvidenceSink{SinkName: "atlas_management", URL: opts.managementURL, BearerToken: os.Getenv("ATLAS_MANAGEMENT_TOKEN")})
	}
	return atlas.NewEngine(engineOpts)
}

func inspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	opts := addAgentFlags(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	engine, err := newEngine(opts)
	if err != nil {
		return err
	}
	defer engine.Close()
	var flow atlas.Flow
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, maxRequestBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&flow); err != nil {
		return fmt.Errorf("decode flow: %w", err)
	}
	decision, err := engine.Inspect(context.Background(), flow)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(decision)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	opts := addAgentFlags(fs)
	listen := fs.String("listen", "127.0.0.1:8765", "Local inspection API listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	engine, err := newEngine(opts)
	if err != nil {
		return err
	}
	defer engine.Close()
	apiToken := os.Getenv("ATLAS_API_TOKEN")
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "atlas-agent", "version": "0.1.0"})
	})
	mux.HandleFunc("POST /v1/inspect", func(w http.ResponseWriter, r *http.Request) {
		if apiToken != "" && r.Header.Get("Authorization") != "Bearer "+apiToken {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		defer r.Body.Close()
		var flow atlas.Flow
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
	server := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	_, _ = fmt.Fprintf(os.Stdout, "Atlas inspection API listening on http://%s\n", *listen)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
