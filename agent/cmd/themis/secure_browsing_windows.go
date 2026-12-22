// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows/registry"
)

var browserIncognitoPolicies = []struct {
	name string
	path string
}{
	{name: "Chrome", path: `SOFTWARE\Policies\Google\Chrome`},
	{name: "Edge", path: `SOFTWARE\Policies\Microsoft\Edge`},
}

// applyIncognitoPolicy deliberately leaves existing browser configuration
// untouched for none. Enable and Disable map to the documented enterprise
// policy values 0 and 1 respectively.
func applyIncognitoPolicy(mode string) error {
	if mode == "" || mode == "none" {
		return nil
	}
	var value uint32
	switch mode {
	case "enable":
		value = 0
	case "disable":
		value = 1
	default:
		return fmt.Errorf("invalid incognito mode")
	}
	for _, browser := range browserIncognitoPolicies {
		key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, browser.path, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("configure %s incognito policy: %w", browser.name, err)
		}
		err = key.SetDWordValue("IncognitoModeAvailability", value)
		closeErr := key.Close()
		if err != nil {
			return fmt.Errorf("configure %s incognito policy: %w", browser.name, err)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s incognito policy: %w", browser.name, closeErr)
		}
	}
	return nil
}
