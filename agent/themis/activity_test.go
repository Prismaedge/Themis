package themis

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func validActivity() Activity {
	return Activity{
		SchemaVersion: ActivitySchemaV1,
		ActivityID:    "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1",
		OccurredAt:    time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		EndpointID:    "WIN11-TEST",
		EndpointUser:  `DOMAIN\testuser`,
		Process:       ProcessIdentity{Name: "chrome.exe", PID: 42},
		Provider:      "Unclassified",
		Channel:       ChannelClipboard,
		Action:        ActionCopy,
		Destination:   Destination{Service: "local clipboard"},
		Artifact: &ArtifactMetadata{
			MediaType: "text/plain", FileExtension: ".TXT", DeclaredSize: 25,
			ContentSHA256: strings.Repeat("a", 64),
		},
	}
}

func TestActivityValidationAndNormalization(t *testing.T) {
	activity := validActivity()
	normalized, err := activity.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	if normalized.Artifact.FileExtension != ".txt" {
		t.Fatalf("extension = %q", normalized.Artifact.FileExtension)
	}
	if normalized.SchemaName() != "themis.activity.v1" {
		t.Fatalf("schema = %q", normalized.SchemaName())
	}
}

func TestActivityRejectsUnsafeMetadata(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Activity)
	}{
		{"schema", func(a *Activity) { a.SchemaVersion = 0 }},
		{"uuid", func(a *Activity) { a.ActivityID = "not-a-uuid" }},
		{"timestamp", func(a *Activity) { a.OccurredAt = time.Time{} }},
		{"endpoint", func(a *Activity) { a.EndpointID = "" }},
		{"process path", func(a *Activity) { a.Process.Name = `C:\tools\chrome.exe` }},
		{"host path", func(a *Activity) { a.Destination.Host = "example.com/private" }},
		{"suffix", func(a *Activity) { a.Artifact.FileExtension = "txt" }},
		{"digest", func(a *Activity) { a.Artifact.ContentSHA256 = "invalid" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			activity := validActivity()
			test.mutate(&activity)
			if _, err := activity.Normalized(); err == nil {
				t.Fatal("invalid activity accepted")
			}
		})
	}
}

func TestInspectActivityUsesUnifiedEngineAndSensorEvidence(t *testing.T) {
	sink := &memorySink{}
	engine, err := NewEngine(Options{Mode: "audit", EndpointID: "WIN11-TEST", Sinks: []EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	activity := validActivity()
	const source = "synthetic clipboard marker"
	decision, err := engine.InspectActivity(context.Background(), activity, source)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Activity == nil || decision.Activity.ActivityID != activity.ActivityID {
		t.Fatalf("activity identity missing: %+v", decision.Activity)
	}
	if decision.Transport != TransportClipboard || decision.Sensor == nil || decision.Sensor.RecordType != "activity" {
		t.Fatalf("sensor evidence missing: %+v", decision)
	}
	if decision.Coverage.Mediated {
		t.Fatal("native clipboard activity was incorrectly marked as mediated")
	}
	if len(sink.events) != 1 {
		t.Fatalf("events = %d", len(sink.events))
	}
	encoded, err := json.Marshal(sink.events[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), source) {
		t.Fatal("raw clipboard text entered exported evidence")
	}
}

type fakeActivitySink struct{ called bool }

func (s *fakeActivitySink) Emit(_ context.Context, _ Activity, _ ArtifactStream) error {
	s.called = true
	return nil
}

func TestActivitySinkContract(t *testing.T) {
	var sink ActivitySink = &fakeActivitySink{}
	if err := sink.Emit(context.Background(), validActivity(), nil); err != nil {
		t.Fatal(err)
	}
	if !sink.(*fakeActivitySink).called {
		t.Fatal("activity was not emitted")
	}
}

func TestActivityInspectionFailureIsExplicit(t *testing.T) {
	activity := validActivity()
	activity.Inspection = &InspectionEvidence{Status: "unavailable", ReasonCode: "native_api_unavailable"}
	normalized, err := activity.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	if normalized.Inspection.Status != "unavailable" || normalized.Inspection.ReasonCode != "native_api_unavailable" {
		t.Fatalf("inspection evidence = %+v", normalized.Inspection)
	}
	activity.Inspection.Status = "clean"
	if _, err := activity.Normalized(); err == nil {
		t.Fatal("clean inspection status was accepted")
	}
}

func TestActivityBehaviorCountersAreBounded(t *testing.T) {
	activity := validActivity()
	activity.Behavior = &BehaviorEvidence{ActiveSessions: 1, ReasonCodes: []string{"usb_device_connected"}}
	if _, err := activity.Normalized(); err != nil {
		t.Fatal(err)
	}
	activity.Behavior.ActiveSessions = -1
	if _, err := activity.Normalized(); err == nil {
		t.Fatal("negative behavior counter accepted")
	}
}
