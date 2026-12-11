// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"regexp"
	"strings"
)

var policySensitiveValue = regexp.MustCompile(`(?i)(bearer\s+)[^\s,;]+|(?:github_pat_[A-Za-z0-9_]+|ghp_[A-Za-z0-9]+|sk-[A-Za-z0-9_-]+|AKIA[A-Z0-9]{16})`)

// safePolicyError keeps configuration and transport diagnostics actionable
// without copying bearer tokens or credential-shaped values into Docker logs.
func safePolicyError(err error) string {
	if err == nil {
		return ""
	}
	value := policySensitiveValue.ReplaceAllString(err.Error(), "[REDACTED]")
	value = strings.ReplaceAll(value, "\n", " ")
	if len(value) > 512 {
		value = value[:512]
	}
	return value
}
