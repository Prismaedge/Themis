package main

import (
	"context"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

func TestBrowserObservationMapsConfirmedBlock(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "block", FailureMode: "fail_closed"})
	content := []byte("customer_id,email,aws_key,ssn\n1,user@example.com,AKIAIOSFODNN7EXAMPLE,123-45-6789\n")
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.MediaType = "text/csv"
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()})
	if response.Decision == nil || response.Decision.Action != "block" {
		t.Fatalf("decision=%+v", response.Decision)
	}
	if response.Decision.ContentFingerprint == "" || response.Decision.ExpiresAt.IsZero() {
		t.Fatal("decision identity or expiry missing")
	}
}

func TestBrowserObservationFailClosedDoesNotMarkIncompleteClean(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "block", FailureMode: "fail_closed"})
	content := []byte("%PDF-1.4\nnot actually extractable")
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.MediaType = "application/pdf"
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()})
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.AllowContinue {
		t.Fatalf("decision=%+v", response.Decision)
	}
	if response.Status == browserproto.StatusObserved {
		t.Fatal("incomplete inspection was reported as clean")
	}
}

func TestBrowserObservationAuditNeverBlocks(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "observe", FailureMode: "fail_closed"})
	content := []byte("customer_id,email,aws_key,ssn\n1,user@example.com,AKIAIOSFODNN7EXAMPLE,123-45-6789\n")
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.MediaType = "text/csv"
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()})
	if response.Decision == nil || response.Decision.Action != "observe" || !response.Decision.AllowContinue {
		t.Fatalf("decision=%+v", response.Decision)
	}
}
