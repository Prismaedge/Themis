// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import "runtime"

func platformDescription() string {
	return runtime.GOOS
}
