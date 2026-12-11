// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"github.com/Prismaedge/Themis/agent/internal/config"
	"github.com/Prismaedge/Themis/agent/internal/scanner"
)

// shouldHardBlockWebSocketDLP applies Themis's explicit all-observe contract to
// text frames. Incomplete inspection stays fail-closed; a completed credential
// finding becomes evidence instead of closing an AI provider's chat channel.
func shouldHardBlockWebSocketDLP(matches []scanner.TextDLPMatch, cfg *config.Config) bool {
	if cfg != nil && cfg.ObserveCore && !cfg.EnforceEnabled() {
		return scanner.HasInspectionLimit(matches)
	}
	if cfg == nil {
		return shouldHardBlockCriticalDLP(matches, false)
	}
	return shouldHardBlockCriticalDLP(matches, cfg.EnforceEnabled())
}
