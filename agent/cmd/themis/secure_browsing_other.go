// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import "fmt"

func applyIncognitoPolicy(mode string) error {
	if mode == "" || mode == "none" {
		return nil
	}
	if mode == "enable" || mode == "disable" {
		return fmt.Errorf("incognito browser policy requires Windows")
	}
	return fmt.Errorf("invalid incognito mode")
}
