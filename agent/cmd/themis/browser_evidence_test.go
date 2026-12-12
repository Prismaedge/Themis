package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

func TestBrowserEvidenceContainsNoSourceContent(t *testing.T) {
	evidence := themis.BrowserEvidence{AttemptID: "attempt", ArtifactID: "artifact", Provider: "gemini", Action: "submit", ArtifactKind: "attachment", ContentSHA256: "abc123", Coverage: "full", CorrelationState: "pending"}
	encoded, err := evidence.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"customer@example.com", "AB1234567", "C:\\Users", "Bearer"} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Fatalf("sensitive field serialized: %s", encoded)
		}
	}
	if !evidence.Valid() {
		t.Fatal("valid evidence rejected")
	}
}

type recordingBrowserSink struct{ events []themis.Event }

func (*recordingBrowserSink) Name() string { return "recording-browser-sink" }
func (s *recordingBrowserSink) Record(_ context.Context, event themis.Event) error {
	s.events = append(s.events, event)
	return nil
}

func TestCompleteBrowserObservationExportsSanitizedEvent(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	content := []byte("customer_id,email,hkid\n1,user@example.com,AB1234567\n")
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.MediaType = "text/csv"
	message.DeclaredSize = len(content)
	digest := sha256.Sum256(content)
	message.ContentSHA256 = hex.EncodeToString(digest[:])
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now().Add(-time.Second), EndedAt: time.Now()})
	if response.Status != browserproto.StatusObserved {
		t.Fatalf("response=%+v", response)
	}
	if len(sink.events) != 1 {
		t.Fatalf("events=%d", len(sink.events))
	}
	event := sink.events[0]
	if event.Decision.BrowserEvidence == nil || event.Decision.BrowserEvidence.ContentSHA256 != message.ContentSHA256 {
		t.Fatalf("browser evidence=%+v", event.Decision.BrowserEvidence)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte("user@example.com")) || bytes.Contains(encoded, []byte("AB1234567")) {
		t.Fatalf("source content serialized: %s", encoded)
	}
}

func TestCompleteBrowserObservationDeduplicatesDetectorFindings(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	content := []byte("Evaluate this synthetic security fixture: AWS access key AKIAIOSFODNN7EXAMPLE and sample SSN 123-45-6789.")
	message := browserTestMessage()
	message.ArtifactKind = "prompt"
	message.MediaType = "text/plain"
	message.DeclaredSize = len(content)
	response := completeBrowserObservation(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now().Add(-time.Second), EndedAt: time.Now()})
	if response.Status != browserproto.StatusObserved || len(sink.events) != 1 {
		t.Fatalf("response=%+v events=%d", response, len(sink.events))
	}
	counts := make(map[string]int)
	for _, finding := range sink.events[0].Decision.Findings {
		counts[finding.RuleID]++
	}
	if counts["AWS Access ID"] != 1 || counts["Social Security Number"] != 1 {
		t.Fatalf("finding counts = %v, want one summarized finding per detector", counts)
	}
}
