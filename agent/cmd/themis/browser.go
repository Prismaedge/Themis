// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/Prismaedge/Themis/agent/internal/audit"
	"github.com/Prismaedge/Themis/agent/internal/cliutil"
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/killswitch"
	"github.com/Prismaedge/Themis/agent/internal/metrics"
	"github.com/Prismaedge/Themis/agent/internal/proxy"
	"github.com/Prismaedge/Themis/agent/internal/rules"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

type browserMediator struct {
	proxy      *proxy.Proxy
	killSwitch *killswitch.Controller
	logger     *audit.Logger
	opts       agentFlags
	errors     chan error
}

func startBrowserMediator(ctx context.Context, engine *themis.Engine, opts *agentFlags) (*browserMediator, error) {
	if opts.browserListen == "" || opts.gatewayProxy != "" {
		return &browserMediator{errors: make(chan error)}, nil
	}
	host, _, err := net.SplitHostPort(opts.browserListen)
	if err != nil {
		return nil, fmt.Errorf("browser listen address: %w", err)
	}
	if !opts.gatewayMode && host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("browser mediation must listen on loopback unless explicitly deployed as a central gateway")
		}
	}
	cfg := config.Defaults()
	cfg.Mode = opts.mode
	if opts.mode == "audit" {
		cfg.Enforce = new(bool)
		cfg.MediaPolicy.Enabled = new(bool)
		cfg.ObserveCore = true
		cfg.AdaptiveEnforcement.Enabled = false
	}
	if err := configureInternalNetworks(cfg); err != nil {
		return nil, err
	}
	cfg.FetchProxy.Listen = opts.browserListen
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	cfg.WebSocketProxy.OriginPolicy = config.OriginPolicyForward
	cfg.WebSocketProxy.ForwardCookies = true
	cfg.WebSocketProxy.PreserveUserAgent = true
	cfg.BrowserShield.Enabled = true
	cfg.ResponseScanning.ExemptDomains = append(cfg.ResponseScanning.ExemptDomains, "gemini.gstatic.com", "www.googletagmanager.com")
	cfg.TLSInterception.Enabled = true
	cfg.TLSInterception.CACertPath = opts.tlsCACert
	cfg.TLSInterception.CAKeyPath = opts.tlsCAKey
	cfg.TLSInterception.InspectionDomains = append([]string(nil), defaultCopilotInspectionDomains...)
	cfg.TLSInterception.LimitToInspectionDomains = true
	cfg.TLSInterception.PassthroughDomains = requiredGatewayPassthrough(cfg.TLSInterception.PassthroughDomains)
	cfg.Rules.RulesDir = opts.rulesDir
	loaded := rules.MergeIntoConfig(cfg, cliutil.Version)
	if len(loaded.Errors) > 0 {
		return nil, fmt.Errorf("load browser mediation rules: %s", loaded.Errors[0].Reason)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate browser mediation: %w", err)
	}
	scannerCore, err := scanner.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("create browser scanner: %w", err)
	}
	ks := killswitch.New(cfg)
	observer := &themis.MediationObserver{Engine: engine, GatewayMode: opts.gatewayMode, OnError: func(err error) {
		agentLog.Error("mediation_delivery_failed", "Mediated decision delivery failed", map[string]any{"component": "browser_mediation"})
	}}
	if opts.gatewayMode {
		observer.OnConnection = func(record themis.ConnectionRecord) {
			agentLog.Info("gateway_connection", "Mediated AI gateway connection", map[string]any{
				"component": "gateway", "endpoint_id": record.EndpointID, "request_id": record.RequestID,
				"provider": record.Provider, "hostname": record.Hostname, "transport": record.Transport,
				"direction": record.Direction, "session_id": record.SessionID, "verdict": record.Verdict,
				"conversation": record.Conversation, "finding_count": record.FindingCount, "finding_rules": record.FindingRules,
			})
		}
	}
	var auditStream io.Writer = os.Stderr
	if opts.gatewayMode {
		auditStream = &themis.GatewayAuditWriter{Writer: os.Stdout}
	}
	auditLogger, err := audit.NewWithStream("json", "stderr", "", true, true, auditStream)
	if err != nil {
		scannerCore.Close()
		return nil, fmt.Errorf("create browser audit logger: %w", err)
	}
	proxyOptions := []proxy.Option{proxy.WithCaptureObserver(observer), proxy.WithKillSwitch(ks)}
	if opts.gatewayMode {
		proxyOptions = append(proxyOptions, proxy.WithIngressGuard(themis.GatewayIngressGuard))
	}
	mediated, err := proxy.New(cfg, auditLogger, scannerCore, metrics.New(), proxyOptions...)
	if err != nil {
		auditLogger.Close()
		scannerCore.Close()
		return nil, fmt.Errorf("create browser mediator: %w", err)
	}
	if err := mediated.LoadCertCache(cfg); err != nil {
		auditLogger.Close()
		scannerCore.Close()
		return nil, fmt.Errorf("initialize browser TLS certificates: %w", err)
	}
	mediator := &browserMediator{proxy: mediated, killSwitch: ks, logger: auditLogger, opts: *opts, errors: make(chan error, 1)}
	go func() {
		err := mediated.Start(ctx)
		scannerCore.Close()
		mediator.errors <- err
	}()
	agentLog.Info("browser_mediation_start", "Pipelock TLS browser mediation started", map[string]any{"component": "browser_mediation", "listen": opts.browserListen})
	return mediator, nil
}

func (m *browserMediator) Close() {
	if m != nil && m.logger != nil {
		m.logger.Close()
	}
}

func (m *browserMediator) SetPaused(paused bool) {
	if m != nil && m.killSwitch != nil {
		m.killSwitch.SetAPI(paused)
	}
}

func (m *browserMediator) ApplyPolicies(policies []signedPolicyItem, profileSets ...[]signedConnectionProfile) error {
	if m == nil || m.proxy == nil {
		return nil
	}
	cfg := config.Defaults()
	allObserve := true
	for _, policy := range policies {
		if policy.Action != "observe" {
			allObserve = false
		}
		switch policy.ID {
		case "secret-egress":
			cfg.RequestBodyScanning.Enabled = policy.Enabled
			cfg.RequestBodyScanning.Action = policyPipelockAction(policy.Action)
			cfg.Redaction.Enabled = policy.Enabled && policy.Action == "redact"
		case "prompt-injection":
			cfg.ResponseScanning.Enabled = policy.Enabled
			cfg.ResponseScanning.Action = policyPipelockAction(policy.Action)
		case "tool-poisoning":
			cfg.MCPToolScanning.Enabled = policy.Enabled
			cfg.MCPToolScanning.Action = policyPipelockAction(policy.Action)
		case "pii-redaction":
			cfg.Redaction.Enabled = policy.Enabled && policy.Action == "redact"
		}
	}
	if allObserve {
		cfg.Mode = "audit"
		cfg.Enforce = new(bool)
		cfg.MediaPolicy.Enabled = new(bool)
		cfg.ObserveCore = true
		cfg.AdaptiveEnforcement.Enabled = false
	} else {
		cfg.Mode = "balanced"
	}
	if err := configureInternalNetworks(cfg); err != nil {
		return err
	}
	cfg.FetchProxy.Listen = m.opts.browserListen
	cfg.ForwardProxy.Enabled = true
	cfg.WebSocketProxy.Enabled = true
	cfg.WebSocketProxy.OriginPolicy = config.OriginPolicyForward
	cfg.WebSocketProxy.ForwardCookies = true
	cfg.WebSocketProxy.PreserveUserAgent = true
	cfg.BrowserShield.Enabled = true
	cfg.ResponseScanning.ExemptDomains = append(cfg.ResponseScanning.ExemptDomains, "gemini.gstatic.com", "www.googletagmanager.com")
	cfg.TLSInterception.Enabled = true
	cfg.TLSInterception.CACertPath = m.opts.tlsCACert
	cfg.TLSInterception.CAKeyPath = m.opts.tlsCAKey
	cfg.TLSInterception.InspectionDomains = append([]string(nil), defaultCopilotInspectionDomains...)
	cfg.TLSInterception.LimitToInspectionDomains = true
	cfg.TLSInterception.PassthroughDomains = requiredGatewayPassthrough(cfg.TLSInterception.PassthroughDomains)
	cfg.Rules.RulesDir = m.opts.rulesDir
	loaded := rules.MergeIntoConfig(cfg, cliutil.Version)
	if len(loaded.Errors) > 0 {
		return fmt.Errorf("load signed policy rules: %s", loaded.Errors[0].Reason)
	}
	if len(profileSets) > 0 {
		cfg.TLSInterception.InspectionDomains = connectionInspectionDomains(profileSets[0])
		passthrough, err := connectionProfilePassthrough(profileSets[0], cfg.TLSInterception.PassthroughDomains)
		if err != nil {
			return fmt.Errorf("compile connection profiles: %w", err)
		}
		cfg.TLSInterception.PassthroughDomains = passthrough
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	core, err := scanner.New(cfg)
	if err != nil {
		return err
	}
	if !m.proxy.Reload(cfg, core) {
		return fmt.Errorf("Pipelock rejected policy hot reload")
	}
	return nil
}

func policyPipelockAction(action string) string {
	switch action {
	case "observe":
		return "warn"
	case "redact":
		return "strip"
	default:
		return "block"
	}
}

var mandatoryGatewayPassthrough = []string{"*.cloudflare.com", "*.msauth.net", "*.msftauth.net", "browser.events.data.microsoft.com"}
var defaultCopilotInspectionDomains = []string{"copilot.com", "copilot.microsoft.com", "copilot.cloud.microsoft", "substrate.office.com", "go.trouter.skype.com", "ms-sso.copilot.com", "ms-sso.copilot.microsoft.com", "graph.microsoft.com"}

// requiredGatewayPassthrough is independent of editable connection profiles:
// these Microsoft authentication, Cloudflare challenge, and telemetry endpoints
// must never be TLS intercepted, including while a profile is disabled or syncing.
func requiredGatewayPassthrough(existing []string) []string {
	result := append([]string(nil), existing...)
	for _, required := range mandatoryGatewayPassthrough {
		found := false
		for _, host := range existing {
			if config.NormalizeHostPattern(host) == required {
				found = true
				break
			}
		}
		if !found {
			result = append(result, required)
		}
	}
	return result
}

func connectionProfilePassthrough(profiles []signedConnectionProfile, existing []string) ([]string, error) {
	unique := make(map[string]struct{}, len(existing))
	for _, host := range existing {
		unique[config.NormalizeHostPattern(host)] = struct{}{}
	}
	for _, profile := range profiles {
		if !profile.Enabled {
			continue
		}
		for _, host := range profile.BypassDomains {
			normalized := config.NormalizeHostPattern(host)
			if normalized == "" {
				return nil, fmt.Errorf("profile %s has an empty bypass domain", profile.ID)
			}
			unique[normalized] = struct{}{}
		}
		for _, rawURL := range profile.BypassURLs {
			parsed, err := url.Parse(rawURL)
			if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" {
				return nil, fmt.Errorf("profile %s has invalid HTTPS bypass URL %q", profile.ID, rawURL)
			}
			// HTTPS bypass occurs at CONNECT, before a URL path is visible. A URL
			// rule therefore admits only its hostname into host-level passthrough.
			unique[config.NormalizeHostPattern(parsed.Hostname())] = struct{}{}
		}
	}
	result := make([]string, 0, len(unique))
	for host := range unique {
		result = append(result, host)
	}
	sort.Strings(result)
	return result, nil
}

// connectionInspectionDomains returns the complete TLS allowlist. Providers in
// discovery mode contribute no content-inspection hosts, but remain visible in
// CONNECT metadata. A legacy Copilot profile defaults to conversation coverage.
func connectionInspectionDomains(profiles []signedConnectionProfile) []string {
	if len(profiles) == 0 {
		return append([]string(nil), defaultCopilotInspectionDomains...)
	}
	unique := make(map[string]struct{})
	for _, profile := range profiles {
		if !profile.Enabled {
			continue
		}
		mode := profile.InspectionMode
		domains := profile.InspectionDomains
		if mode == "" && profile.ID == "copilot" {
			mode = "conversation"
			if len(domains) == 0 {
				domains = defaultCopilotInspectionDomains
			}
		}
		if mode != "conversation" {
			continue
		}
		for _, host := range domains {
			if host = config.NormalizeHostPattern(host); host != "" {
				unique[host] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(unique))
	for host := range unique {
		result = append(result, host)
	}
	sort.Strings(result)
	return result
}
