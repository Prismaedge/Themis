//go:build !windows

// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package atlas

func ResolveProcessName(_ int) string { return "" }
