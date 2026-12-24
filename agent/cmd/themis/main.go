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
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/cli"
	"github.com/Prismaedge/Themis/agent/themis"
)

const (
	agentVersion   = "0.1.27"
	maxRequestBody = 1 << 20
)

func main() {
	logger, loggerErr := openDiagnosticLogger()
	agentLog = logger
	if loggerErr == nil {
		defer logger.Close()
		logger.Info("agent_start", "Themis endpoint agent starting", map[string]any{"component": commandName(os.Args[1:])})
	}
	if err := run(os.Args[1:]); err != nil {
		if loggerErr == nil {
			logger.Error("agent_exit", err.Error(), map[string]any{"component": commandName(os.Args[1:])})
		}
		_, _ = fmt.Fprintln(os.Stderr, "themis:", err)
		os.Exit(1)
	}
	if loggerErr == nil {
		logger.Info("agent_exit", "Themis endpoint agent stopped", map[string]any{"component": commandName(os.Args[1:])})
	}
}

func commandName(args []string) string {
	if len(args) == 0 {
		return "help"
	}
	return args[0]
}

func run(args []string) error {
	args = nativeHostCommand(filepath.Base(os.Args[0]), args)
	if len(args) == 0 {
		usage()
		return nil
	}
	switch args[0] {
	case "inspect":
		return inspect(args[1:])
	case "enroll":
		return enrollCommand(args[1:])
	case "serve":
		return serve(args[1:])
	case "tray":
		return tray(args[1:])
	case "native-host":
		return serveNativeHost(args[1:])
	case "run", "mcp", "tls":
		os.Args = append([]string{"pipelock"}, args...)
		return cli.Execute()
	case "version":
		_, _ = fmt.Fprintf(os.Stdout, "Themis endpoint agent v%s\n", agentVersion)
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	_, _ = fmt.Fprintln(os.Stdout, `Themis Windows endpoint agent

  themis serve   Start the local inspection API
  themis tray    Start the inspection API with Windows tray controls
  themis inspect Read one Flow JSON object from stdin
  themis enroll  Establish SIC endpoint trust using THEMIS_ACTIVATION_TOKEN
  themis run     Start mediated HTTP/WebSocket proxy (Pipelock core)
  themis mcp     Start mediated MCP proxy (Pipelock core)
  themis native-host Start the browser native-messaging shim
  themis version Print the agent version`)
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
	clipboardSensor bool
	usbSensor       bool
	approved        string
}

func addAgentFlags(fs *flag.FlagSet) *agentFlags {
	opts := &agentFlags{}
	fs.StringVar(&opts.mode, "mode", "audit", "Policy mode: balanced, strict, or audit (observe-only)")
	fs.StringVar(&opts.rulesDir, "rules", "", "Directory containing signed Pipelock rule bundles")
	fs.StringVar(&opts.presidioURL, "presidio-url", "", "Presidio Analyzer base URL")
	fs.StringVar(&opts.guardrailURL, "guardrail-url", "", "AI Guardrail evaluation endpoint")
	fs.StringVar(&opts.firewallURL, "firewall-url", "", "AI Firewall event ingestion endpoint")
	fs.StringVar(&opts.managementURL, "management-url", "", "Themis Management event ingestion endpoint")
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
	fs.BoolVar(&opts.clipboardSensor, "clipboard-sensor", false, "Enable the native clipboard DLP sensor in the interactive tray session")
	fs.BoolVar(&opts.usbSensor, "usb-sensor", false, "Enable native USB session evidence in the interactive tray session")
	return opts
}

func newEngine(opts *agentFlags) (*themis.Engine, error) {
	hostname, _ := os.Hostname()
	engineOpts := themis.Options{
		Mode: opts.mode, RulesDir: opts.rulesDir, EndpointID: hostname, EndpointUser: endpointUser(),
		FailClosed: opts.failClosed, IncludeRedactedContent: opts.includeContent,
	}
	for _, provider := range strings.Split(opts.approved, ",") {
		if provider = strings.TrimSpace(provider); provider != "" {
			engineOpts.ApprovedProviders = append(engineOpts.ApprovedProviders, provider)
		}
	}
	if verdictURL := strings.TrimSpace(os.Getenv("THEMIS_URL_VERDICT_URL")); verdictURL != "" {
		engineOpts.URLVerdicts = &themis.HTTPURLVerdictProvider{Endpoint: verdictURL, BearerToken: os.Getenv("THEMIS_URL_VERDICT_TOKEN"), Scope: os.Getenv("THEMIS_URL_VERDICT_SCOPE")}
	}
	if opts.localAnalysis && opts.presidioURL != "" {
		engineOpts.Analyzers = append(engineOpts.Analyzers, &themis.PresidioAnalyzer{AnalyzerURL: opts.presidioURL, BearerToken: os.Getenv("THEMIS_PRESIDIO_TOKEN")})
	}
	if opts.localAnalysis && opts.guardrailURL != "" {
		engineOpts.Analyzers = append(engineOpts.Analyzers, &themis.GuardrailAnalyzer{URL: opts.guardrailURL, BearerToken: os.Getenv("THEMIS_GUARDRAIL_TOKEN")})
	}
	if opts.gatewayProxy == "" && opts.firewallURL != "" {
		token := os.Getenv("THEMIS_FIREWALL_TOKEN")
		if token == "" {
			token = os.Getenv("THEMIS_MANAGEMENT_TOKEN")
		}
		engineOpts.Sinks = append(engineOpts.Sinks, &themis.HTTPEvidenceSink{SinkName: "ai_firewall", URL: opts.firewallURL, BearerToken: token})
	}
	if opts.managementURL != "" && !opts.gatewayMode {
		// Browser evidence originates on this endpoint even when network mediation
		// is delegated to the central gateway, so it still needs a Management sink.
		client, err := managementHTTPClient(opts.managementURL, 10*time.Second)
		if err != nil {
			return nil, fmt.Errorf("configure Management SIC transport: %w", err)
		}
		engineOpts.Sinks = append(engineOpts.Sinks, &themis.HTTPEvidenceSink{SinkName: "themis_management", URL: opts.managementURL, BearerToken: os.Getenv("THEMIS_MANAGEMENT_TOKEN"), Client: client})
	}
	for index, sink := range engineOpts.Sinks {
		if opts.gatewayMode {
			buffered, err := themis.WithOfflineQueue(sink)
			if err != nil {
				return nil, err
			}
			engineOpts.Sinks[index] = themis.WithAsyncEvidenceSink(buffered, 2048, func(error) {
				agentLog.Error("gateway_delivery_failed", "Asynchronous AI Firewall delivery failed", map[string]any{"component": "gateway"})
			}, func(event themis.Event) {
				if event.RedactedText == "" && len(event.Decision.Findings) == 0 && event.Decision.Verdict == themis.VerdictAllow {
					agentLog.Info("discovery_metadata_shed", "Low-priority discovery metadata shed under load", map[string]any{"component": "gateway", "provider": event.Decision.Attribution.Provider, "endpoint_id": event.EndpointID})
					return
				}
				agentLog.Error("gateway_queue_full", "Evidence queue capacity reached for conversation or security evidence", map[string]any{"component": "gateway", "provider": event.Decision.Attribution.Provider, "endpoint_id": event.EndpointID, "request_id": event.Decision.ID})
			})
			continue
		}
		buffered, err := themis.WithOfflineQueue(sink)
		if err != nil {
			return nil, err
		}
		engineOpts.Sinks[index] = buffered
	}
	if !opts.gatewayMode {
		cacheFile := strings.TrimSpace(os.Getenv("THEMIS_URL_VERDICT_CACHE_FILE"))
		if cacheFile == "" && os.Getenv("ProgramData") != "" {
			cacheFile = filepath.Join(os.Getenv("ProgramData"), "Themis", "url-verdict-cache.json")
		}
		engineOpts.URLVerdictCacheFile = cacheFile
	}
	return themis.NewEngine(engineOpts)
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
	var flow themis.Flow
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
	_, _ = fmt.Fprintf(os.Stdout, "Themis inspection API listening on http://%s\n", *listen)
	return local.Start()
}

func apiTokenFromEnvironment() string {
	return os.Getenv("THEMIS_API_TOKEN")
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
