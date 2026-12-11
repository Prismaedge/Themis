// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"

	"github.com/Prismaedge/Themis/agent/internal/capture"
)

// identifiedCaptureObserver preserves Pipelock's declared or verified upstream
// identity on every capture surface without changing the downstream observer.
type identifiedCaptureObserver struct {
	next   capture.CaptureObserver
	name   string
	source string
}

func (o identifiedCaptureObserver) decorate(request *capture.CaptureRequest) {
	if request == nil {
		return
	}
	if request.MCPServerName == "" {
		request.MCPServerName = o.name
	}
	if request.MCPServerIdentitySource == "" {
		request.MCPServerIdentitySource = o.source
	}
}
func (o identifiedCaptureObserver) ObserveURLVerdict(ctx context.Context, rec *capture.URLVerdictRecord) {
	o.decorate(&rec.Request)
	o.next.ObserveURLVerdict(ctx, rec)
}
func (o identifiedCaptureObserver) ObserveResponseVerdict(ctx context.Context, rec *capture.ResponseVerdictRecord) {
	o.decorate(&rec.Request)
	o.next.ObserveResponseVerdict(ctx, rec)
}
func (o identifiedCaptureObserver) ObserveDLPVerdict(ctx context.Context, rec *capture.DLPVerdictRecord) {
	o.decorate(&rec.Request)
	o.next.ObserveDLPVerdict(ctx, rec)
}
func (o identifiedCaptureObserver) ObserveCEEVerdict(ctx context.Context, rec *capture.CEERecord) {
	o.decorate(&rec.Request)
	o.next.ObserveCEEVerdict(ctx, rec)
}
func (o identifiedCaptureObserver) ObserveToolPolicyVerdict(ctx context.Context, rec *capture.ToolPolicyRecord) {
	o.decorate(&rec.Request)
	o.next.ObserveToolPolicyVerdict(ctx, rec)
}
func (o identifiedCaptureObserver) ObserveToolScanVerdict(ctx context.Context, rec *capture.ToolScanRecord) {
	o.decorate(&rec.Request)
	o.next.ObserveToolScanVerdict(ctx, rec)
}
func (o identifiedCaptureObserver) Close() error { return o.next.Close() }
