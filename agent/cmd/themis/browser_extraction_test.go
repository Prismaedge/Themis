package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

func TestBrowserObservationScansExtractedPDFText(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "block", FailureMode: "fail_closed"})
	content := []byte("%PDF-1.4\nsynthetic container")
	text := []byte("Synthetic credential fixture AKIAIOSFODNN7EXAMPLE")
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.MediaType = "application/pdf"
	message.DeclaredSize = len(content)
	message.FileExtension = ".pdf"
	message.InspectionTextBase64 = base64.StdEncoding.EncodeToString(text)
	textDigest := sha256.Sum256(text)
	message.InspectionTextSHA256 = hex.EncodeToString(textDigest[:])
	contentDigest := sha256.Sum256(content)
	message.ContentSHA256 = hex.EncodeToString(contentDigest[:])
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()})
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.ContentFingerprint != message.ContentSHA256 {
		t.Fatalf("decision=%+v", response.Decision)
	}
	if len(sink.events) != 1 || sink.events[0].Decision.BrowserEvidence == nil || sink.events[0].Decision.BrowserEvidence.Coverage != "full" {
		t.Fatalf("extracted PDF coverage was not recorded: %+v", sink.events)
	}
}
