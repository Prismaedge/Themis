// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestThemisObserveCoreReleasesCompletedHeaderFinding(t *testing.T) {
	cfg := config.Defaults()
	cfg.Enforce = new(bool)
	result := &BodyScanResult{
		Clean:  false,
		Action: config.ActionBlock,
		DLPMatches: []scanner.TextDLPMatch{{
			PatternName: "GitHub Token",
			Severity:    config.SeverityCritical,
		}},
	}
	action, hardBlock := headerDLPDecision(result, cfg)
	if action != config.ActionBlock || !hardBlock {
		t.Fatalf("default core floor = action %q hardBlock %t, want block", action, hardBlock)
	}
	cfg.ObserveCore = true
	action, hardBlock = headerDLPDecision(result, cfg)
	if action != config.ActionWarn || hardBlock {
		t.Fatalf("Themis all-observe = action %q hardBlock %t, want warn without hard block", action, hardBlock)
	}
	if headerDLPStopsRequest("", hardBlock, action, cfg.EnforceEnabled()) {
		t.Fatal("completed observed header finding still stops the request")
	}
}

func TestThemisObserveCoreKeepsIncompleteInspectionFailClosed(t *testing.T) {
	if !headerDLPStopsRequest("incomplete", false, config.ActionWarn, false) {
		t.Fatal("incomplete inspection was released in observe mode")
	}
	cfg := config.Defaults()
	cfg.ObserveCore = true
	if !enforcedBlock(nil, config.ActionBlock, true) {
		t.Fatal("nil configuration no longer fails closed")
	}
	if enforcedBlock(cfg, config.ActionBlock, true) {
		t.Fatal("completed core finding was not released by explicit Themis observation")
	}
}

func TestThemisCloudflarePassthroughBoundary(t *testing.T) {
	domains := []string{"*.cloudflare.com"}
	for _, host := range []string{"challenges.cloudflare.com", "a.b.cloudflare.com"} {
		if !isPassthrough(host, domains) {
			t.Fatalf("expected Cloudflare subdomain %q to use passthrough", host)
		}
	}
	for _, host := range []string{"cloudflare.com", "evilcloudflare.com", "cloudflare.com.evil.example"} {
		if isPassthrough(host, domains) {
			t.Fatalf("unrelated host %q matched Cloudflare passthrough", host)
		}
	}
}

func TestThemisMicrosoftPassthroughBoundary(t *testing.T) {
	domains := []string{"*.msauth.net", "*.msftauth.net", "browser.events.data.microsoft.com"}
	for _, host := range []string{"logincdn.msauth.net", "login.msftauth.net", "browser.events.data.microsoft.com"} {
		if !isPassthrough(host, domains) {
			t.Errorf("expected Microsoft host %q to use passthrough", host)
		}
	}
	for _, host := range []string{"msftauth.net.evil.example", "browser.events.data.microsoft.com.evil.example"} {
		if isPassthrough(host, domains) {
			t.Errorf("unrelated host %q matched Microsoft passthrough", host)
		}
	}
}
