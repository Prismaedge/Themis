// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package audit

// LogTLSPassthrough records a deliberate CONNECT bypass as informational
// coverage evidence. It contains only the authority and connection metadata,
// never inner HTTP traffic, headers, or payloads.
func (l *Logger) LogTLSPassthrough(ctx LogContext) {
	if !l.includeAllowed {
		return
	}
	e := newLogEntry(l.zl.Info(), EventTLSPassthrough).
		optStr("target", connectAuthority(ctx.target)).
		optStr("client_ip", ctx.clientIP).
		optStr("request_id", ctx.requestID).
		correlationField(ctx.correlation).
		agentField(ctx.agent, ctx.agentAuth)
	e.msg("TLS passthrough configured")
	if l.emitter != nil {
		l.emitEvent(string(EventTLSPassthrough), e.fields)
	}
}
