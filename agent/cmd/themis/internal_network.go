// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/Prismaedge/Themis/agent/internal/config"
)

// configureInternalNetworks adds only explicitly approved corporate CIDRs to
// SSRF's existing allowlist. It never enables a blanket private-network bypass.
func configureInternalNetworks(cfg *config.Config) error {
	for _, raw := range strings.Split(os.Getenv("THEMIS_SSRF_IP_ALLOWLIST"), ",") {
		cidr := strings.TrimSpace(raw)
		if cidr == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return fmt.Errorf("THEMIS_SSRF_IP_ALLOWLIST entry %q: %w", cidr, err)
		}
		cfg.SSRF.IPAllowlist = append(cfg.SSRF.IPAllowlist, cidr)
	}
	return nil
}
