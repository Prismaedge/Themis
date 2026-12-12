// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"testing"
)

func TestScanTextForDLPHKIDRequiresValidCheckDigit(t *testing.T) {
	core := MustNew(testConfig())
	defer core.Close()
	tests := []struct {
		name string
		text string
		want bool
	}{
		{name: "single letter parentheses", text: "Customer HKID: A123456(3).", want: true},
		{name: "single letter compact", text: "Customer HKID: A1234563.", want: true},
		{name: "two letters", text: "Customer HKID: AB123456(9).", want: true},
		{name: "A check digit", text: "Customer HKID: A000002(A).", want: true},
		{name: "lowercase", text: "Customer HKID: z614055(7).", want: true},
		{name: "wrong check digit", text: "Synthetic invalid identifier: A123456(7).", want: false},
		{name: "wrong A check digit", text: "Synthetic invalid identifier: A123456(A).", want: false},
		{name: "shape with unmatched parenthesis", text: "Synthetic invalid identifier: A123456(3.", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := core.ScanTextForDLP(context.Background(), test.text)
			found := false
			for _, match := range result.Matches {
				if match.PatternName == "Hong Kong Identity Card" {
					found = true
					break
				}
			}
			if found != test.want {
				t.Fatalf("HKID finding = %v, want %v; matches=%+v", found, test.want, result.Matches)
			}
		})
	}
}
