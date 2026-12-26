// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

import (
	"strings"
	"testing"
)

func TestSemanticPromptDefinesCodeAndAdministrativePrecedence(t *testing.T) {
	for _, marker := range []string{
		"Debugging, writing, modifying, or reviewing code is Code or technical work",
		"Explanation-only code discussion remains Summarize or analyze unless corrected/new code is requested",
		"Local form filling and administrative record entry are Data entry or administrative work",
		"Explicit external transfer remains Data export or sharing",
	} {
		if !strings.Contains(semanticSystemPrompt, marker) {
			t.Errorf("semantic prompt is missing %q", marker)
		}
	}
}
