// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import "testing"

func TestWindowsPlatformDescription(t *testing.T) {
	tests := []struct {
		name           string
		displayVersion string
		buildNumber    string
		want           string
	}{
		{name: "Windows 11", displayVersion: "24H2", buildNumber: "26100", want: "Windows 11 24H2"},
		{name: "Windows 10", displayVersion: "22H2", buildNumber: "19045", want: "Windows 10 22H2"},
		{name: "unknown build", displayVersion: "24H2", buildNumber: "invalid", want: "Windows"},
		{name: "missing release", displayVersion: "", buildNumber: "26100", want: "Windows"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := windowsPlatformDescription(test.displayVersion, test.buildNumber); got != test.want {
				t.Fatalf("windowsPlatformDescription(%q, %q) = %q, want %q", test.displayVersion, test.buildNumber, got, test.want)
			}
		})
	}
}
