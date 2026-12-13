// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package hkid

import "testing"

func TestValid(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "single letter parentheses", value: "A123456(3)", want: true},
		{name: "single letter compact", value: "A1234563", want: true},
		{name: "single letter zero check", value: "A000007(0)", want: true},
		{name: "single letter A check", value: "A000002(A)", want: true},
		{name: "single letter documented example", value: "Z614055(7)", want: true},
		{name: "space between serial halves", value: "A123 456(3)", want: true},
		{name: "hyphen between serial halves", value: "A123-456(3)", want: true},
		{name: "two letters with spaced serial", value: "AB123 456(9)", want: true},
		{name: "spaced serial wrong checksum", value: "A123 456(7)", want: false},
		{name: "spaced serial compact check rejected", value: "A123 4563", want: false},
		{name: "two letters parentheses", value: "AB123456(9)", want: true},
		{name: "two letters compact", value: "AB1234569", want: true},
		{name: "lowercase accepted", value: "z614055(7)", want: true},
		{name: "wrong numeric check", value: "A123456(7)", want: false},
		{name: "wrong A check", value: "A123456(A)", want: false},
		{name: "missing open parenthesis", value: "A1234563)", want: false},
		{name: "missing close parenthesis", value: "A123456(3", want: false},
		{name: "short serial", value: "A12345(3)", want: false},
		{name: "long serial", value: "A1234567(3)", want: false},
		{name: "three letter prefix", value: "ABC123456(3)", want: false},
		{name: "surrounding whitespace", value: " A123456(3) ", want: false},
		{name: "separator after prefix", value: "A 123456(3)", want: false},
		{name: "separator before check digit", value: "A123456 (3)", want: false},
		{name: "multiple internal separators", value: "A12 3 456(3)", want: false},
		{name: "empty", value: "", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := Valid(test.value); got != test.want {
				t.Fatalf("Valid(%q) = %v, want %v", test.value, got, test.want)
			}
		})
	}
}
