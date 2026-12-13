// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/getlantern/systray"
)

//go:embed assets/themis.ico
var themisTrayIcon []byte

func tray(args []string) error {
	fs := flag.NewFlagSet("tray", flag.ContinueOnError)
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startManagementHeartbeat(ctx, opts, engine)
	startAgentUpdater(ctx, opts)
	startNumbatSensor(ctx, opts)
	clipboardSensor := startClipboardSensor(ctx, opts, engine)
	if clipboardSensor != nil {
		defer clipboardSensor.Close()
	}
	usbSensor := startUSBSensor(ctx, opts, engine)
	if usbSensor != nil {
		defer usbSensor.Close()
	}
	browser, err := startBrowserMediator(ctx, engine, opts)
	if err != nil {
		return err
	}
	defer browser.Close()
	startPolicySync(ctx, engine, browser, opts)
	defer func() {
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()
		_ = local.Shutdown(shutdownCtx)
	}()
	var runErr error
	systray.Run(func() {
		runErr = runTrayMenu(ctx, local, opts.managementURL, browser, opts.gatewayProxy)
	}, func() {})
	return runErr
}

func runTrayMenu(ctx context.Context, local *localInspectionServer, managementURL string, browser *browserMediator, gatewayProxy ...string) error {
	systray.SetIcon(themisTrayIcon)
	systray.SetTooltip("Themis Agent v" + agentVersion + " — Running")
	versionItem := systray.AddMenuItem("Themis Agent v"+agentVersion, "Installed Themis endpoint agent version")
	versionItem.Disable()
	statusItem := systray.AddMenuItem("Status: Running", "Local inspection API state")
	statusItem.Disable()
	policyItem := systray.AddMenuItem("Policy: "+shortPolicyHash(local.engine.PolicyHash()), "Canonical active policy hash: "+local.engine.PolicyHash())
	policyItem.Disable()
	serverItem := systray.AddMenuItem("Server: not configured", "Themis Management connection")
	serverItem.Disable()
	systray.AddSeparator()
	pauseItem := systray.AddMenuItem("Pause inspection", "Reject new inspection requests until resumed")
	quitItem := systray.AddMenuItem("Quit Themis", "Stop the local inspection API and remove the tray icon")
	agentLog.Info("tray_ready", "Windows tray icon initialized", map[string]any{"component": "tray", "listen": local.server.Addr, "management_host": managementHost(managementURL)})

	probeResults := make(chan bool, 1)
	if managementURL == "" {
		serverItem.SetTitle("Server: not configured")
	} else {
		serverItem.SetTitle("Server: checking " + managementHost(managementURL))
		go probeManagement(ctx, managementURL, os.Getenv("THEMIS_MANAGEMENT_TOKEN"), probeResults)
	}
	serverErrors := make(chan error, 1)
	go func() { serverErrors <- local.Start() }()

	setStatus := func() {
		if local.Paused() {
			statusItem.SetTitle("Status: Paused")
			pauseItem.SetTitle("Resume inspection")
			systray.SetTooltip("Themis Agent v" + agentVersion + " — Paused")
			return
		}
		statusItem.SetTitle("Status: Running")
		pauseItem.SetTitle("Pause inspection")
		systray.SetTooltip("Themis Agent v" + agentVersion + " — Running")
	}

	for {
		select {
		case <-pauseItem.ClickedCh:
			paused := !local.Paused()
			if len(gatewayProxy) > 0 && gatewayProxy[0] != "" {
				if err := setGatewayProxyPaused(gatewayProxy[0], paused); err != nil {
					statusItem.SetTitle("Status: Unable to change gateway enrollment")
					agentLog.Error("gateway_pause_failed", "Unable to update Windows gateway proxy enrollment", map[string]any{"component": "tray"})
					continue
				}
			}
			local.SetPaused(paused)
			browser.SetPaused(paused)
			setStatus()
		case connected := <-probeResults:
			state := "unavailable"
			if connected {
				state = "connected"
			}
			serverItem.SetTitle("Server: " + state + " " + managementHost(managementURL))
		case <-quitItem.ClickedCh:
			systray.Quit()
			return nil
		case err := <-browser.errors:
			if err == nil {
				err = fmt.Errorf("browser mediation stopped")
			}
			statusItem.SetTitle("Status: Browser mediation error")
			systray.SetTooltip("Themis Agent — browser mediation error")
			systray.Quit()
			return fmt.Errorf("browser mediation: %w", err)
		case err := <-serverErrors:
			if err != nil {
				statusItem.SetTitle("Status: API error")
				systray.SetTooltip("Themis Agent — inspection API error")
				systray.Quit()
				return fmt.Errorf("inspection API: %w", err)
			}
			return nil
		case <-ctx.Done():
			return nil
		}
	}
}

func probeManagement(ctx context.Context, rawURL, token string, results chan<- bool) {
	client, err := managementHTTPClient(rawURL, 3*time.Second)
	if err != nil {
		results <- false
		return
	}
	for {
		connected := false
		requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(requestCtx, http.MethodGet, managementHealthURL(rawURL), nil)
		if err == nil {
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			resp, requestErr := client.Do(req)
			if requestErr == nil {
				connected = resp.StatusCode >= 200 && resp.StatusCode < 300
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}
		cancel()
		select {
		case results <- connected:
		case <-ctx.Done():
			return
		}
		timer := time.NewTimer(10 * time.Second)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

func managementHealthURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	path := strings.TrimSuffix(parsed.Path, "/")
	if strings.HasSuffix(path, "/api/events") {
		path = strings.TrimSuffix(path, "/api/events") + "/api/health"
	} else {
		path = "/api/health"
	}
	parsed.Path = path
	parsed.RawQuery = ""
	parsed.Fragment = ""
	return parsed.String()
}

func managementHost(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return rawURL
	}
	return parsed.Host
}

func shortPolicyHash(hash string) string {
	if len(hash) <= 23 {
		return hash
	}
	return hash[:23] + "…"
}
