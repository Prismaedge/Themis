// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiagnosticLoggerWritesStructuredMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.jsonl")
	t.Setenv("THEMIS_LOG_FILE", path)
	logger, err := openDiagnosticLogger()
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("test_event", "component started", map[string]any{"component": "tray"})
	logger.Close()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{`"event":"test_event"`, `"component":"tray"`, `"version":"` + agentVersion + `"`} {
		if !strings.Contains(string(content), expected) {
			t.Fatalf("log missing %s: %s", expected, content)
		}
	}
}

func TestDiagnosticLoggerRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.jsonl")
	t.Setenv("THEMIS_LOG_FILE", path)
	logger, err := openDiagnosticLogger()
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("before_rotation", "initial log", nil)
	logger.mu.Lock()
	logger.rotateLocked()
	logger.mu.Unlock()
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	logger.Close()
}
