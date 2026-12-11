// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

func TestInternalNetworkAllowlistIsExplicit(t *testing.T) {
	t.Setenv("THEMIS_SSRF_IP_ALLOWLIST", "10.128.0.0/16")
	cfg := config.Defaults()
	if err := configureInternalNetworks(cfg); err != nil {
		t.Fatal(err)
	}
	core := scanner.MustNew(cfg)
	defer core.Close()
	if !core.IsIPAllowlisted(net.ParseIP("10.128.1.10")) {
		t.Fatal("approved corporate destination was not allowlisted")
	}
	if core.IsIPAllowlisted(net.ParseIP("10.129.1.10")) {
		t.Fatal("allowlist expanded beyond its configured CIDR")
	}
}

func TestInternalNetworkAllowlistRejectsInvalidCIDR(t *testing.T) {
	t.Setenv("THEMIS_SSRF_IP_ALLOWLIST", "10.128.1.10")
	if err := configureInternalNetworks(config.Defaults()); err == nil {
		t.Fatal("invalid CIDR was accepted")
	}
}
