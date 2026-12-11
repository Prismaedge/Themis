// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestManagementEndpointURL(t *testing.T) {
	got := managementEndpointURL("http://10.128.1.93:8080/api/events?ignored=true", "/api/endpoints/heartbeat")
	want := "http://10.128.1.93:8080/api/endpoints/heartbeat"
	if got != want {
		t.Fatalf("managementEndpointURL() = %q, want %q", got, want)
	}
}
