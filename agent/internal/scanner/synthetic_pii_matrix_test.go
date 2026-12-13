// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// TestSyntheticPIIDetectionMatrix characterizes representation changes separately
// from invalid identifiers. Every value is synthetic; a detected finding must be
// for the named pattern rather than an unrelated DLP rule.
func TestSyntheticPIIDetectionMatrix(t *testing.T) {
	const (
		card = "4111111111111111"
		iban = "GB29NWBK60161331926819"
		hkid = "A123456(3)"
	)

	fullwidth := func(value string) string {
		return strings.Map(func(r rune) rune {
			if r >= '!' && r <= '~' {
				return r + 0xFEE0
			}
			return r
		}, value)
	}
	encoded := func(value string) string {
		return base64.StdEncoding.EncodeToString([]byte(value))
	}

	tests := []struct {
		group   string
		name    string
		text    string
		pattern string
		want    bool
	}{
		{group: "card", name: "canonical", text: "Card: " + card, pattern: "Credit Card Number", want: true},
		{group: "card", name: "spaces", text: "Card: 4111 1111 1111 1111", pattern: "Credit Card Number", want: true},
		{group: "card", name: "hyphens", text: "Card: 4111-1111-1111-1111", pattern: "Credit Card Number", want: true},
		{group: "card", name: "fullwidth digits", text: "Card: " + fullwidth(card), pattern: "Credit Card Number", want: true},
		{group: "card", name: "zero-width insertion", text: "Card: 4111\u200b1111\u200b1111\u200b1111", pattern: "Credit Card Number", want: true},
		{group: "card", name: "URL-encoded hyphens", text: "Card: 4111%2D1111%2D1111%2D1111", pattern: "Credit Card Number", want: true},
		{group: "card", name: "Base64", text: "Card: " + encoded(card), pattern: "Credit Card Number", want: true},
		{group: "card", name: "bad Luhn checksum", text: "Card: 4111111111111112", pattern: "Credit Card Number", want: false},
		{group: "card", name: "missing digit", text: "Card: 411111111111111", pattern: "Credit Card Number", want: false},

		{group: "IBAN", name: "canonical", text: "Wire: " + iban, pattern: "IBAN", want: true},
		{group: "IBAN", name: "fullwidth", text: "Wire: " + fullwidth(iban), pattern: "IBAN", want: true},
		{group: "IBAN", name: "zero-width insertion", text: "Wire: GB29\u200bNWBK\u200b60161331926819", pattern: "IBAN", want: true},
		{group: "IBAN", name: "Base64", text: "Wire: " + encoded(iban), pattern: "IBAN", want: true},
		{group: "IBAN", name: "punctuation-bounded display spaces", text: "Wire: GB29 NWBK 6016 1331 9268 19", pattern: "IBAN", want: true},
		{group: "IBAN", name: "prose-bounded display spaces", text: "Wire to GB29 NWBK 6016 1331 9268 19 immediately", pattern: "IBAN", want: true},
		{group: "IBAN", name: "display hyphens", text: "Wire: GB29-NWBK-6016-1331-9268-19", pattern: "IBAN", want: true},
		{group: "IBAN", name: "URL-encoded display spaces", text: "Wire: GB29%20NWBK%206016%201331%209268%2019", pattern: "IBAN", want: true},
		{group: "IBAN", name: "formatted bad Mod97 checksum", text: "Wire to GB00 NWBK 6016 1331 9268 19 immediately", pattern: "IBAN", want: false},
		{group: "IBAN", name: "formatted fake country", text: "Wire to ZZ29 NWBK 6016 1331 9268 19 immediately", pattern: "IBAN", want: false},
		{group: "IBAN", name: "formatted candidate glued to prose", text: "Wire to notGB29 NWBK 6016 1331 9268 19 immediately", pattern: "IBAN", want: false},
		{group: "IBAN", name: "bad Mod97 checksum", text: "Wire: GB00NWBK60161331926819", pattern: "IBAN", want: false},

		{group: "HKID", name: "canonical parentheses", text: "Customer: " + hkid, pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "compact", text: "Customer: A1234563", pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "lowercase", text: "Customer: a123456(3)", pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "fullwidth", text: "Customer: " + fullwidth(hkid), pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "zero-width insertion", text: "Customer: A123\u200b456(3)", pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "Base64", text: "Customer: " + encoded(hkid), pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "punctuation-bounded internal space", text: "Customer: A123 456(3)", pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "prose-bounded internal space", text: "Customer A123 456(3) today", pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "internal hyphen", text: "Customer A123-456(3) today", pattern: "Hong Kong Identity Card", want: true},
		{group: "HKID", name: "spaced bad checksum", text: "Customer A123 456(7) today", pattern: "Hong Kong Identity Card", want: false},
		{group: "HKID", name: "spaced candidate glued to prose", text: "Customer notA123 456(3) today", pattern: "Hong Kong Identity Card", want: false},
		{group: "HKID", name: "bad checksum", text: "Customer: A123456(7)", pattern: "Hong Kong Identity Card", want: false},
		{group: "HKID", name: "unmatched parenthesis", text: "Customer: A123456(3", pattern: "Hong Kong Identity Card", want: false},
	}

	s := MustNew(testConfig())
	defer s.Close()
	for _, test := range tests {
		t.Run(test.group+"/"+test.name, func(t *testing.T) {
			result := s.ScanTextForDLP(context.Background(), test.text)
			got := false
			for _, match := range result.Matches {
				if match.PatternName == test.pattern {
					got = true
					break
				}
			}
			t.Logf("synthetic_pii_matrix group=%s case=%q pattern=%q detected=%t want=%t", test.group, test.name, test.pattern, got, test.want)
			if got != test.want {
				t.Fatalf("detected=%t want=%t; matches=%+v", got, test.want, result.Matches)
			}
		})
	}
}

func TestSyntheticPIIFormattedFindingsNotDuplicated(t *testing.T) {
	tests := []struct {
		name    string
		text    string
		pattern string
	}{
		{name: "spaced IBAN", text: "Wire: GB29 NWBK 6016 1331 9268 19", pattern: "IBAN"},
		{name: "hyphenated IBAN", text: "Wire: GB29-NWBK-6016-1331-9268-19", pattern: "IBAN"},
		{name: "URL-encoded spaced IBAN", text: "Wire: GB29%20NWBK%206016%201331%209268%2019", pattern: "IBAN"},
		{name: "spaced HKID", text: "Customer: A123 456(3)", pattern: "Hong Kong Identity Card"},
		{name: "hyphenated HKID", text: "Customer: A123-456(3)", pattern: "Hong Kong Identity Card"},
	}
	s := MustNew(testConfig())
	defer s.Close()
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := s.ScanTextForDLP(context.Background(), test.text)
			count := 0
			for _, match := range result.Matches {
				if match.PatternName == test.pattern {
					count++
				}
			}
			if count != 1 {
				t.Fatalf("%s findings = %d, want 1; matches=%+v", test.pattern, count, result.Matches)
			}
		})
	}
}
