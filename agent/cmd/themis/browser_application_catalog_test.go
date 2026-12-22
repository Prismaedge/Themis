// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestBrowserProviderAndHostExpandedApplications(t *testing.T) {
	tests := []struct {
		provider string
		name     string
		host     string
	}{
		{provider: "gemini", name: "Gemini", host: "gemini.google.com"},
		{provider: "microsoft_copilot", name: "Microsoft Copilot", host: "copilot.cloud.microsoft"},
		{provider: "gmail", name: "Gmail", host: "mail.google.com"},
		{provider: "outlook", name: "Outlook", host: "outlook.office.com"},
		{provider: "facebook", name: "Facebook", host: "facebook.com"},
		{provider: "onedrive", name: "OneDrive", host: "onedrive.live.com"},
		{provider: "google_drive", name: "Google Drive", host: "drive.google.com"},
	}
	for _, test := range tests {
		t.Run(test.provider, func(t *testing.T) {
			name, host := browserProviderAndHost(test.provider)
			if name != test.name || host != test.host {
				t.Fatalf("provider=%s name=%q host=%q", test.provider, name, host)
			}
		})
	}
	name, host := browserProviderAndHost("unknown-application")
	if name != "Unclassified" || host != "" {
		t.Fatalf("unknown application misattributed: name=%q host=%q", name, host)
	}
}
