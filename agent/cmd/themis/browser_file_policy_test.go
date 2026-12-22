// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestBrowserUploadFileTypePolicyBlocksWithoutDLPFinding(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced"})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	policy := themis.ChannelPolicy{
		ID: "executable-uploads", Name: "Executable uploads", Channel: "browser_upload", Enabled: true, Action: "block",
		ActivityActions: []string{"upload"}, FileExtensions: []string{".exe"}, MinimumAgentVersion: "0.1.18",
	}
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{policy}, "files-v1"); err != nil {
		t.Fatal(err)
	}
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.Action = "file_select"
	message.MediaType = "application/octet-stream"
	message.FileExtension = ".exe"
	content := []byte("synthetic-binary")
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()})
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.ReasonCode != "policy_restricted" {
		t.Fatalf("file-type policy response=%+v", response)
	}
	if len(response.Decision.Findings) != 0 {
		t.Fatalf("file-type policy invented DLP findings: %+v", response.Decision.Findings)
	}
}

func TestBrowserUploadBlockWithoutDataTypesHonorsLoggingDisabled(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	logging := false
	policy := themis.ChannelPolicy{ID: "all-uploads", Channel: "browser_upload", Enabled: true, Action: "block", MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging}
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{policy}, "files-logging-v1"); err != nil {
		t.Fatal(err)
	}
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.Action = "file_select"
	message.FileExtension = ".exe"
	content := []byte("synthetic-binary")
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()})
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.PolicyID != "all-uploads" {
		t.Fatalf("response=%+v", response)
	}
	if len(sink.events) != 0 {
		t.Fatalf("logging-disabled events=%d", len(sink.events))
	}
}
