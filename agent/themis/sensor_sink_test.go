package themis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
)

type recordingArtifact struct {
	io.Reader
	metadata ArtifactMetadata
	closed   bool
}

func (a *recordingArtifact) Metadata() ArtifactMetadata { return a.metadata }
func (a *recordingArtifact) Close() error               { a.closed = true; return nil }

func TestEngineActivitySinkValidatesDigestsAndReleasesArtifacts(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", Sinks: []EvidenceSink{sink}})
	activity := validActivity()
	const source = "synthetic clipboard marker"
	digest := sha256.Sum256([]byte(source))
	activity.Artifact.ContentSHA256 = hex.EncodeToString(digest[:])
	activity.Artifact.DeclaredSize = int64(len(source))
	artifact := &recordingArtifact{Reader: bytes.NewReader([]byte(source)), metadata: *activity.Artifact}
	if err := (EngineActivitySink{Engine: engine}).Emit(context.Background(), activity, artifact); err != nil {
		t.Fatal(err)
	}
	if !artifact.closed {
		t.Fatal("artifact was not released")
	}
	if len(sink.events) != 1 || sink.events[0].Decision.Activity == nil {
		t.Fatalf("events = %+v", sink.events)
	}
}

func TestEngineActivitySinkRejectsMismatchedArtifactMetadata(t *testing.T) {
	engine := testEngine(t, Options{Mode: "audit"})
	activity := validActivity()
	activity.Artifact.FileExtension = ".csv"
	artifact := &recordingArtifact{Reader: strings.NewReader("x"), metadata: ArtifactMetadata{MediaType: "text/plain", FileExtension: ".txt", DeclaredSize: 1}}
	if err := (EngineActivitySink{Engine: engine}).Emit(context.Background(), activity, artifact); err == nil {
		t.Fatal("metadata mismatch accepted")
	}
	if !artifact.closed {
		t.Fatal("rejected artifact was not closed")
	}

	activity = validActivity()
	activity.Artifact.DeclaredSize = 2
	artifact = &recordingArtifact{Reader: strings.NewReader("x"), metadata: *activity.Artifact}
	if err := (EngineActivitySink{Engine: engine}).Emit(context.Background(), activity, artifact); err == nil {
		t.Fatal("incomplete artifact accepted")
	}
	if !artifact.closed {
		t.Fatal("incomplete artifact was not closed")
	}
}

func TestEngineActivitySinkUsesStreamMetadataWhenActivityOmitsArtifact(t *testing.T) {
	sink := &memorySink{}
	engine := testEngine(t, Options{Mode: "audit", Sinks: []EvidenceSink{sink}})
	activity := validActivity()
	activity.Artifact = nil
	metadata := ArtifactMetadata{MediaType: "text/plain", FileExtension: ".TXT", DeclaredSize: 3}
	artifact := &recordingArtifact{Reader: strings.NewReader("abc"), metadata: metadata}
	if err := (EngineActivitySink{Engine: engine}).Emit(context.Background(), activity, artifact); err != nil {
		t.Fatal(err)
	}
	if !artifact.closed || len(sink.events) != 1 {
		t.Fatalf("closed=%v events=%d", artifact.closed, len(sink.events))
	}
	if got := sink.events[0].Decision.Activity.Artifact; got == nil || got.FileExtension != ".txt" {
		t.Fatalf("artifact metadata = %+v", got)
	}
}
