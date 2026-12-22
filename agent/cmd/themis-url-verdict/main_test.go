// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import "testing"

func TestListenAddressRequiresTLSOutsideLoopback(t *testing.T) {
	for _, listen := range []string{"127.0.0.1:8790", "localhost:8790", "[::1]:8790"} {
		if err := validListenAddress(listen, false); err != nil {
			t.Errorf("loopback %s rejected: %v", listen, err)
		}
	}
	if err := validListenAddress("0.0.0.0:8790", false); err == nil {
		t.Fatal("plaintext non-loopback listen accepted")
	}
	if err := validListenAddress("0.0.0.0:8790", true); err != nil {
		t.Fatal(err)
	}
	if err := validListenAddress("not-an-address", true); err == nil {
		t.Fatal("invalid listen address accepted")
	}
}
