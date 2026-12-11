// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/Prismaedge/Themis/agent/themis"
	"testing"
)

func TestFirewallSkipsOnlyStreamingSnapshotEnrichment(t *testing.T) {
	partial := themis.Event{RedactedText: "partial", Decision: themis.Decision{Coverage: themis.Coverage{SkipEnrichment: true}}}
	if firewallNeedsEnrichment(partial) {
		t.Fatal("partial streaming response was sent for expensive enrichment")
	}
	final := themis.Event{RedactedText: "final"}
	if !firewallNeedsEnrichment(final) {
		t.Fatal("final response was not enriched")
	}
	metadata := themis.Event{}
	if firewallNeedsEnrichment(metadata) {
		t.Fatal("metadata-only event was enriched")
	}
}
