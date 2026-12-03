// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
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

const (
	agentVersion   = "0.1.10"
	maxRequestBody = 1 << 20
)

func main() {
	logger, loggerErr := openDiagnosticLogger()
	agentLog = logger
	if loggerErr == nil {
		defer logger.Close()
		logger.Info("agent_start", "Atlas endpoint agent starting", map[string]any{"component": commandName(os.Args[1:])})
	}
	if err := run(os.Args[1:]); err != nil {
		if loggerErr == nil {
			logger.Error("agent_exit", err.Error(), map[string]any{"component": commandName(os.Args[1:])})
		}
		_, _ = fmt.Fprintln(os.Stderr, "atlas:", err)
		os.Exit(1)
	}
	if loggerErr == nil {
		logger.Info("agent_exit", "Atlas endpoint agent stopped", map[string]any{"component": commandName(os.Args[1:])})
	}
}

func commandName(args []string) string {
	if len(args) == 0 {
		return "help"
	}
	return args[0]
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
	case "tray":
		return tray(args[1:])
	case "run", "mcp", "tls":
		os.Args = append([]string{"pipelock"}, args...)
		return cli.Execute()
	case "version":
		_, _ = fmt.Fprintf(os.Stdout, "Atlas endpoint agent v%s\n", agentVersion)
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
  atlas tray    Start the inspection API with Windows tray controls
  atlas inspect Read one Flow JSON object from stdin
  atlas run     Start mediated HTTP/WebSocket proxy (Pipelock core)
  atlas mcp     Start mediated MCP proxy (Pipelock core)
  atlas version Print the agent version`)
}

type agentFlags struct {
	mode            string
	rulesDir        string
	presidioURL     string
	guardrailURL    string
	firewallURL     string
	managementURL   string
	browserListen   string
	tlsCACert       string
	tlsCAKey        string
	updatePublicKey string
	failClosed      bool
	includeContent  bool
	localAnalysis   bool
	gatewayMode     bool
	gatewayProxy    string
	approved        string
}

func addAgentFlags(fs *flag.FlagSet) *agentFlags {
	opts := &agentFlags{}
	fs.StringVar(&opts.mode, "mode", "audit", "Policy mode: balanced, strict, or audit (observe-only)")
	fs.StringVar(&opts.rulesDir, "rules", "", "Directory containing signed Pipelock rule bundles")
	fs.StringVar(&opts.presidioURL, "presidio-url", "", "Presidio Analyzer base URL")
	fs.StringVar(&opts.guardrailURL, "guardrail-url", "", "AI Guardrail evaluation endpoint")
	fs.StringVar(&opts.firewallURL, "firewall-url", "", "AI Firewall event ingestion endpoint")
	fs.StringVar(&opts.managementURL, "management-url", "", "Atlas Management event ingestion endpoint")
	fs.StringVar(&opts.browserListen, "browser-listen", "", "Pipelock browser mediation listen address")
	fs.BoolVar(&opts.gatewayMode, "gateway", false, "Run Pipelock as the central gateway, not on an endpoint")
	fs.StringVar(&opts.gatewayProxy, "gateway-proxy", "", "Central gateway HTTP proxy URL; disables local Pipelock mediation")
	fs.StringVar(&opts.tlsCACert, "tls-ca-cert", "", "TLS interception CA certificate path")
	fs.StringVar(&opts.tlsCAKey, "tls-ca-key", "", "TLS interception CA private key path")
	fs.StringVar(&opts.updatePublicKey, "update-public-key", "", "Pinned Ed25519 public key for signed agent updates")
	fs.BoolVar(&opts.failClosed, "fail-closed", false, "Block when an external analyzer is unavailable")
	fs.BoolVar(&opts.includeContent, "include-redacted-content", false, "Export redacted conversation content")
	fs.BoolVar(&opts.localAnalysis, "local-analysis", false, "Run Presidio and Guardrail locally instead of server-side")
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
	if opts.localAnalysis && opts.presidioURL != "" {
		engineOpts.Analyzers = append(engineOpts.Analyzers, &atlas.PresidioAnalyzer{AnalyzerURL: opts.presidioURL, BearerToken: os.Getenv("ATLAS_PRESIDIO_TOKEN")})
	}
	if opts.localAnalysis && opts.guardrailURL != "" {
		engineOpts.Analyzers = append(engineOpts.Analyzers, &atlas.GuardrailAnalyzer{URL: opts.guardrailURL, BearerToken: os.Getenv("ATLAS_GUARDRAIL_TOKEN")})
	}
	if opts.gatewayProxy == "" {
		if opts.firewallURL != "" {
			token := os.Getenv("ATLAS_FIREWALL_TOKEN")
			if token == "" {
				token = os.Getenv("ATLAS_MANAGEMENT_TOKEN")
			}
			engineOpts.Sinks = append(engineOpts.Sinks, &atlas.HTTPEvidenceSink{SinkName: "ai_firewall", URL: opts.firewallURL, BearerToken: token})
		}
		if opts.managementURL != "" && !opts.gatewayMode {
			engineOpts.Sinks = append(engineOpts.Sinks, &atlas.HTTPEvidenceSink{SinkName: "atlas_management", URL: opts.managementURL, BearerToken: os.Getenv("ATLAS_MANAGEMENT_TOKEN")})
		}
	}
	for index, sink := range engineOpts.Sinks {
		if opts.gatewayMode {
			buffered, err := atlas.WithOfflineQueue(sink)
			if err != nil {
				return nil, err
			}
			engineOpts.Sinks[index] = atlas.WithAsyncEvidenceSink(buffered, 2048, func(error) {
				agentLog.Error("gateway_delivery_failed", "Asynchronous AI Firewall delivery failed", map[string]any{"component": "gateway"})
			}, func(event atlas.Event) {
				if event.RedactedText == "" && len(event.Decision.Findings) == 0 && event.Decision.Verdict == atlas.VerdictAllow {
					agentLog.Info("discovery_metadata_shed", "Low-priority discovery metadata shed under load", map[string]any{"component": "gateway", "provider": event.Decision.Attribution.Provider, "endpoint_id": event.EndpointID})
					return
				}
				agentLog.Error("gateway_queue_full", "Evidence queue capacity reached for conversation or security evidence", map[string]any{"component": "gateway", "provider": event.Decision.Attribution.Provider, "endpoint_id": event.EndpointID, "request_id": event.Decision.ID})
			})
			continue
		}
		buffered, err := atlas.WithOfflineQueue(sink)
		if err != nil {
			return nil, err
		}
		engineOpts.Sinks[index] = buffered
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
	local := newLocalInspectionServer(*listen, engine, opts)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startManagementHeartbeat(ctx, opts, engine)
	browser, err := startBrowserMediator(ctx, engine, opts)
	if err != nil {
		return err
	}
	defer browser.Close()
	startPolicySync(ctx, engine, browser, opts)
	go func() {
		if browserErr := <-browser.errors; browserErr != nil {
			agentLog.Error("browser_mediation_exit", browserErr.Error(), map[string]any{"component": "browser_mediation"})
		}
	}()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = local.Shutdown(shutdownCtx)
	}()
	_, _ = fmt.Fprintf(os.Stdout, "Atlas inspection API listening on http://%s\n", *listen)
	return local.Start()
}

func apiTokenFromEnvironment() string {
	return os.Getenv("ATLAS_API_TOKEN")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
