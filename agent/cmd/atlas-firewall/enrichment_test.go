// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"github.com/Prismaedge/Atlas/agent/atlas"
	"testing"
)

func TestFirewallSkipsOnlyStreamingSnapshotEnrichment(t *testing.T) {
	partial := atlas.Event{RedactedText: "partial", Decision: atlas.Decision{Coverage: atlas.Coverage{SkipEnrichment: true}}}
	if firewallNeedsEnrichment(partial) {
		t.Fatal("partial streaming response was sent for expensive enrichment")
	}
	final := atlas.Event{RedactedText: "final"}
	if !firewallNeedsEnrichment(final) {
		t.Fatal("final response was not enriched")
	}
	metadata := atlas.Event{}
	if firewallNeedsEnrichment(metadata) {
		t.Fatal("metadata-only event was enriched")
	}
}
