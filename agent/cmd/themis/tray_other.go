// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import "errors"

func tray(_ []string) error {
	return errors.New("tray command is supported on Windows only")
}
