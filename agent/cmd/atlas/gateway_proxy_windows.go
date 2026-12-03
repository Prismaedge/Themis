// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"fmt"
	"net/url"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

// setGatewayProxyPaused changes only the current user's gateway enrollment.
// Server-side Pipelock and other endpoints remain available.
func setGatewayProxyPaused(rawProxy string, paused bool) error {
	parsed, err := url.Parse(rawProxy)
	if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
		return fmt.Errorf("invalid gateway proxy")
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	enabled := uint32(1)
	if paused {
		enabled = 0
	}
	if err := key.SetDWordValue("ProxyEnable", enabled); err != nil {
		return err
	}
	if !paused {
		if err := key.SetStringValue("ProxyServer", parsed.Host); err != nil {
			return err
		}
	}
	wininet := syscall.NewLazyDLL("wininet.dll")
	for _, option := range []uintptr{39, 37} { // SETTINGS_CHANGED, REFRESH
		_, _, _ = wininet.NewProc("InternetSetOptionW").Call(0, option, 0, 0)
	}
	return nil
}
