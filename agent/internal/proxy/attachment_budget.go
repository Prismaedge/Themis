// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package proxy

import "strings"

const aiAttachmentMaxBodyBytes = 25 * 1024 * 1024

func isAIAttachmentHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "copilot.com", "copilot.microsoft.com", "copilot.cloud.microsoft", "substrate.office.com", "gemini.google.com", "geminiweb-pa.clients6.google.com", "push.clients6.google.com":
		return true
	default:
		return false
	}
}

func aiAttachmentBodyBudget(host string, current int) int {
	if isAIAttachmentHost(host) && current < aiAttachmentMaxBodyBytes {
		return aiAttachmentMaxBodyBytes
	}
	return current
}
