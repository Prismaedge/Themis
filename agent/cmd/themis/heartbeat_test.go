// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"reflect"
	"testing"
)

func TestManagementEndpointURL(t *testing.T) {
	got := managementEndpointURL("http://10.128.1.93:8080/api/events?ignored=true", "/api/endpoints/heartbeat")
	want := "http://10.128.1.93:8080/api/endpoints/heartbeat"
	if got != want {
		t.Fatalf("managementEndpointURL() = %q, want %q", got, want)
	}
}

func TestEndpointUserUsesCurrentInteractiveAccount(t *testing.T) {
	previous := currentOSUser
	currentOSUser = func() (string, error) { return `CONTOSO\alex`, nil }
	t.Cleanup(func() { currentOSUser = previous })
	t.Setenv("USERDOMAIN", "IGNORED")
	t.Setenv("USERNAME", "ignored")
	if got := endpointUser(); got != `CONTOSO\alex` {
		t.Fatalf("endpointUser() = %q, want interactive account", got)
	}
}

func TestEndpointUserFallsBackToWindowsEnvironment(t *testing.T) {
	previous := currentOSUser
	currentOSUser = func() (string, error) { return "", errors.New("unavailable") }
	t.Cleanup(func() { currentOSUser = previous })
	t.Setenv("USERDOMAIN", "WORKGROUP")
	t.Setenv("USERNAME", "alex")
	if got := endpointUser(); got != `WORKGROUP\alex` {
		t.Fatalf("endpointUser() = %q, want Windows environment identity", got)
	}
}

func TestNormalizeEndpointIPsKeepsUniquePrivateAddresses(t *testing.T) {
	got := normalizeEndpointIPs([]string{
		"10.128.1.100/24", "192.168.1.20/16", "10.128.1.100/24",
		"127.0.0.1/8", "169.254.10.10/16", "8.8.8.8/32", "invalid",
	})
	want := []string{"10.128.1.100", "192.168.1.20"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeEndpointIPs() = %v, want %v", got, want)
	}
}

func TestEndpointCoverageDescribesProtocols(t *testing.T) {
	if got := endpointCoverage(); got != "HTTPS + MCP + WebSocket" {
		t.Fatalf("endpointCoverage() = %q, want protocol coverage", got)
	}
}
