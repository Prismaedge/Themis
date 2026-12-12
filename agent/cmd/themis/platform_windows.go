// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

func windowsPlatformDescription(displayVersion, buildNumber string) string {
	displayVersion = strings.TrimSpace(displayVersion)
	build, err := strconv.Atoi(strings.TrimSpace(buildNumber))
	if err != nil || build <= 0 || displayVersion == "" {
		return "Windows"
	}
	if build >= 22000 {
		return "Windows 11 " + displayVersion
	}
	return "Windows 10 " + displayVersion
}

func platformDescription() string {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return "Windows"
	}
	defer key.Close()
	displayVersion, _, _ := key.GetStringValue("DisplayVersion")
	buildNumber, _, _ := key.GetStringValue("CurrentBuildNumber")
	return windowsPlatformDescription(displayVersion, buildNumber)
}
