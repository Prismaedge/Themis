// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"testing"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

type identityTestObserver struct {
	record *capture.DLPVerdictRecord
	closed bool
}

func (o *identityTestObserver) ObserveURLVerdict(context.Context, *capture.URLVerdictRecord) {}
func (o *identityTestObserver) ObserveResponseVerdict(context.Context, *capture.ResponseVerdictRecord) {
}
func (o *identityTestObserver) ObserveDLPVerdict(_ context.Context, rec *capture.DLPVerdictRecord) {
	o.record = rec
}
func (o *identityTestObserver) ObserveCEEVerdict(context.Context, *capture.CEERecord) {}
func (o *identityTestObserver) ObserveToolPolicyVerdict(context.Context, *capture.ToolPolicyRecord) {
}
func (o *identityTestObserver) ObserveToolScanVerdict(context.Context, *capture.ToolScanRecord) {}
func (o *identityTestObserver) Close() error                                                    { o.closed = true; return nil }

func TestCaptureObserverPreservesVerifiedMCPIdentity(t *testing.T) {
	sink := &identityTestObserver{}
	observer := identifiedCaptureObserver{next: sink, name: "vendor-tools", source: "verified-local-session"}
	record := &capture.DLPVerdictRecord{}
	observer.ObserveDLPVerdict(context.Background(), record)
	if record.Request.MCPServerName != "vendor-tools" || record.Request.MCPServerIdentitySource != "verified-local-session" {
		t.Fatalf("identity = %q / %q", record.Request.MCPServerName, record.Request.MCPServerIdentitySource)
	}
	if err := observer.Close(); err != nil || !sink.closed {
		t.Fatalf("close = %v, downstream closed = %t", err, sink.closed)
	}
}
