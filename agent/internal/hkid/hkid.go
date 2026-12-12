// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

// Package hkid validates the public Hong Kong identity-card number format.
// A valid checksum does not establish that an identifier is issued or active.
package hkid

import (
	"regexp"
	"strings"
)

// Pattern is the candidate expression used by local DLP scanners. Valid performs
// the decisive modulo-11 check after this deliberately broad candidate match.
const Pattern = `(?i:\b[A-Z]{1,2}[0-9]{6}(?:[0-9A]\b|\([0-9A]\)))`

var candidate = regexp.MustCompile(`(?i)^([A-Z]{1,2})([0-9]{6})(?:([0-9A])|\(([0-9A])\))$`)

// Valid reports whether value has one or two prefix letters, six serial digits,
// and the correct numeric or A check digit. Parentheses around the check digit
// are optional, but unmatched parentheses and surrounding whitespace are not.
func Valid(value string) bool {
	match := candidate.FindStringSubmatch(strings.ToUpper(value))
	if match == nil {
		return false
	}
	prefix, serial := match[1], match[2]
	check := match[3]
	if check == "" {
		check = match[4]
	}

	letterValue := func(value byte) int { return int(value-'A') + 10 }
	sum := 0
	if len(prefix) == 1 {
		// A single-letter HKID has an implicit space (value 36) in the
		// weight-9 slot; its actual prefix occupies the weight-8 slot.
		sum = 36 * 9
		sum += letterValue(prefix[0]) * 8
	} else {
		sum += letterValue(prefix[0]) * 9
		sum += letterValue(prefix[1]) * 8
	}
	for index, weight := range []int{7, 6, 5, 4, 3, 2} {
		sum += int(serial[index]-'0') * weight
	}
	expected := (11 - sum%11) % 11
	actual := 0
	if check == "A" {
		actual = 10
	} else {
		actual = int(check[0] - '0')
	}
	return actual == expected
}
