// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"strings"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/config"
)

func TestDelegateHTMLToBrowserShield(t *testing.T) {
	body := []byte("<!DOCTYPE html><html><body>" + strings.Repeat("ordinary content ", 20000) + "</body></html>")
	cfg := config.Defaults()
	cfg.BrowserShield.Enabled = true
	core, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer core.Close()
	if !core.delegateHTMLToBrowserShield(body) {
		t.Fatal("large HTML was not delegated to Browser Shield")
	}
	core.browserShieldHTML = false
	if core.delegateHTMLToBrowserShield(body) {
		t.Fatal("delegation occurred with Browser Shield disabled")
	}
	core.browserShieldHTML = true
	if core.delegateHTMLToBrowserShield([]byte("<html><body>small</body></html>")) {
		t.Fatal("small HTML was delegated")
	}
}
