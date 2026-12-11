// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const maxDiagnosticLogSize = 10 << 20

type diagnosticLogger struct {
	mu   sync.Mutex
	path string
	file *os.File
	json *log.Logger
	text *log.Logger
}

var agentLog = disabledDiagnosticLogger()

func disabledDiagnosticLogger() *diagnosticLogger {
	return &diagnosticLogger{json: log.New(ioDiscard{}, "", 0), text: log.New(ioDiscard{}, "", 0)}
}

func openDiagnosticLogger() (*diagnosticLogger, error) {
	if os.Getenv("THEMIS_DISABLE_LOGS") == "1" {
		return disabledDiagnosticLogger(), nil
	}
	path := os.Getenv("THEMIS_LOG_FILE")
	if path == "" {
		logRoot := os.Getenv("ProgramData")
		if logRoot == "" {
			logRoot = os.TempDir()
		}
		path = filepath.Join(logRoot, "Themis", "logs", "agent.jsonl")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return disabledDiagnosticLogger(), fmt.Errorf("create diagnostic log directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return disabledDiagnosticLogger(), fmt.Errorf("open diagnostic log: %w", err)
	}
	return &diagnosticLogger{path: path, file: file, json: log.New(file, "", 0), text: log.New(os.Stderr, "", log.LstdFlags)}, nil
}

func (l *diagnosticLogger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
	}
}

func (l *diagnosticLogger) rotateLocked() {
	if l.file == nil {
		return
	}
	info, err := l.file.Stat()
	if err != nil || info.Size() < maxDiagnosticLogSize {
		return
	}
	_ = l.file.Close()
	archive := l.path + ".1"
	_ = os.Remove(archive)
	_ = os.Rename(l.path, archive)
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	l.file = file
	l.json.SetOutput(file)
}

func (l *diagnosticLogger) event(level, event, message string, fields map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rotateLocked()
	record := map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339Nano), "level": level, "event": event, "message": message, "version": agentVersion}
	for key, value := range fields {
		record[key] = value
	}
	encoded, _ := json.Marshal(record)
	l.json.Print(string(encoded))
	if os.Getenv("THEMIS_STDOUT_JSON") == "1" {
		_, _ = fmt.Fprintln(os.Stdout, string(encoded))
	} else {
		l.text.Print(event + ": " + message)
	}
}

func (l *diagnosticLogger) Info(event, message string, fields map[string]any) {
	l.event("info", event, message, fields)
}
func (l *diagnosticLogger) Error(event, message string, fields map[string]any) {
	l.event("error", event, message, fields)
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
