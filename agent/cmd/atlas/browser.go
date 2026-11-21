// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"net"
	"os"

	"github.com/Prismaedge/Atlas/agent/atlas"
	"github.com/Prismaedge/Atlas/agent/internal/audit"
	"github.com/Prismaedge/Atlas/agent/internal/cliutil"
	"github.com/Prismaedge/Atlas/agent/internal/config"
	"github.com/Prismaedge/Atlas/agent/internal/killswitch"
	"github.com/Prismaedge/Atlas/agent/internal/metrics"
	"github.com/Prismaedge/Atlas/agent/internal/proxy"
	"github.com/Prismaedge/Atlas/agent/internal/rules"
	"github.com/Prismaedge/Atlas/agent/internal/scanner"
)

type browserMediator struct {
	proxy      *proxy.Proxy
	killSwitch *killswitch.Controller
	logger     *audit.Logger
	opts       agentFlags
	errors     chan error
}

func startBrowserMediator(ctx context.Context, engine *atlas.Engine, opts *agentFlags) (*browserMediator, error) {
	if opts.browserListen == "" {
		return &browserMediator{errors: make(chan error)}, nil
	}
	host, _, err := net.SplitHostPort(opts.browserListen)
	if err != nil {
		return nil, fmt.Errorf("browser listen address: %w", err)
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("browser mediation must listen on a loopback address")
		}
	}
	cfg := config.Defaults()
	cfg.Mode = opts.mode
	if opts.mode == "audit" {
		cfg.Enforce = new(bool)
		cfg.MediaPolicy.Enabled = new(bool)
	}
	cfg.FetchProxy.Listen = opts.browserListen
	cfg.ForwardProxy.Enabled = true
	cfg.BrowserShield.Enabled = true
	cfg.ResponseScanning.ExemptDomains = append(cfg.ResponseScanning.ExemptDomains, "gemini.gstatic.com", "www.googletagmanager.com")
	cfg.TLSInterception.Enabled = true
	cfg.TLSInterception.CACertPath = opts.tlsCACert
	cfg.TLSInterception.CAKeyPath = opts.tlsCAKey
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
	observer := &atlas.MediationObserver{Engine: engine, OnError: func(err error) {
		agentLog.Error("mediation_delivery_failed", "Mediated decision delivery failed", map[string]any{"component": "browser_mediation"})
	}}
	auditLogger, err := audit.NewWithStream("json", "stderr", "", true, true, os.Stderr)
	if err != nil {
		scannerCore.Close()
		return nil, fmt.Errorf("create browser audit logger: %w", err)
	}
	mediated, err := proxy.New(cfg, auditLogger, scannerCore, metrics.New(), proxy.WithCaptureObserver(observer), proxy.WithKillSwitch(ks))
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

func (m *browserMediator) ApplyPolicies(policies []signedPolicyItem) error {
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
	} else {
		cfg.Mode = "balanced"
	}
	cfg.FetchProxy.Listen = m.opts.browserListen
	cfg.ForwardProxy.Enabled = true
	cfg.BrowserShield.Enabled = true
	cfg.ResponseScanning.ExemptDomains = append(cfg.ResponseScanning.ExemptDomains, "gemini.gstatic.com", "www.googletagmanager.com")
	cfg.TLSInterception.Enabled = true
	cfg.TLSInterception.CACertPath = m.opts.tlsCACert
	cfg.TLSInterception.CAKeyPath = m.opts.tlsCAKey
	cfg.Rules.RulesDir = m.opts.rulesDir
	loaded := rules.MergeIntoConfig(cfg, cliutil.Version)
	if len(loaded.Errors) > 0 {
		return fmt.Errorf("load signed policy rules: %s", loaded.Errors[0].Reason)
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
