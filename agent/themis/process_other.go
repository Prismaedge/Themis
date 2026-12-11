//go:build !windows

// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package themis

func ResolveProcessName(_ int) string { return "" }
