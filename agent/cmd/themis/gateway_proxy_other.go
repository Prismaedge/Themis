// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

func setGatewayProxyPaused(_ string, _ bool) error { return nil }
