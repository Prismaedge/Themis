package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
	"github.com/Prismaedge/Themis/agent/internal/browserproto"
)

func warnUploadPolicy() themis.ChannelPolicy {
	return themis.ChannelPolicy{
		ID: "browser-uploads", Name: "AI browser uploads", Channel: "browser_upload", Enabled: true, Action: "warn",
		WarningText: "Sensitive content may be leaving the approved AI boundary.", PolicyURL: "https://policy.example.com/ai-dlp",
		OverrideAllowed: true, OverrideReasonRequired: true, MinimumAgentVersion: "0.1.18",
	}
}

func warnTestAttempt(t *testing.T, engine *themis.Engine, warnings *browserWarningStore, policy themis.ChannelPolicy) browserproto.Response {
	t.Helper()
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{policy}, "channel-test-v1"); err != nil {
		t.Fatal(err)
	}
	content := []byte("customer_id,email,aws_key,ssn\n1,user@example.com,AKIAIOSFODNN7EXAMPLE,123-45-6789\n")
	message := browserTestMessage()
	message.ArtifactKind = "attachment"
	message.Action = "file_select"
	message.MediaType = "text/csv"
	message.DeclaredSize = len(content)
	return completeBrowserObservationWithWarnings(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()}, warnings)
}

func overrideMessage(justification string) browserproto.Message {
	return browserproto.Message{
		SchemaVersion: 1, Type: "override", AttemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1",
		ArtifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679", Provider: "gemini", Action: "file_select",
		ArtifactKind: "attachment", ExtensionVersion: "0.1.0", MediaType: "text/csv", DeclaredSize: 42,
		Justification: justification,
	}
}

func TestWarnPolicyHoldsUploadWithSafeMetadata(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	warnings := newBrowserWarningStore()
	response := warnTestAttempt(t, engine, warnings, warnUploadPolicy())
	decision := response.Decision
	if decision == nil || decision.Action != "warn" || decision.AllowContinue {
		t.Fatalf("decision=%+v", decision)
	}
	if decision.PolicyID != "browser-uploads" || decision.WarningText == "" || decision.PolicyURL == "" {
		t.Fatalf("warn metadata missing: %+v", decision)
	}
	if !decision.OverrideAllowed || !decision.OverrideReasonRequired {
		t.Fatalf("override controls missing: %+v", decision)
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("warn decision must validate: %v", err)
	}
	if _, ok := warnings.take("7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", time.Now().UTC()); !ok {
		t.Fatal("warn decision must retain a pending warning for the attempt")
	}
}

func TestChannelPolicyOffOverridesLegacyBlock(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "block", FailureMode: "fail_closed"})
	policy := warnUploadPolicy()
	policy.Action = "off"
	response := warnTestAttempt(t, engine, newBrowserWarningStore(), policy)
	if response.Decision == nil || response.Decision.Action != "allow" || response.Decision.ReasonCode != "policy_off" {
		t.Fatalf("decision=%+v", response.Decision)
	}
}

func TestChannelPolicyObserveNeverBlocks(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "block", FailureMode: "fail_closed"})
	policy := warnUploadPolicy()
	policy.Action = "observe"
	response := warnTestAttempt(t, engine, newBrowserWarningStore(), policy)
	if response.Decision == nil || response.Decision.Action != "observe" || !response.Decision.AllowContinue {
		t.Fatalf("decision=%+v", response.Decision)
	}
}

func TestOverrideAcceptsAuthorizedJustifiedContinuation(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	warnings := newBrowserWarningStore()
	warnTestAttempt(t, engine, warnings, warnUploadPolicy())
	handler := &browserObservationHandler{engine: engine, warnings: warnings}
	justification := "Approved customer support workflow ticket CS-1024"
	response := handler.resolveOverride(context.Background(), overrideMessage(justification))
	if response.Decision == nil || response.Decision.Action != "allow" || response.Decision.ReasonCode != "override_accepted" {
		t.Fatalf("override response=%+v", response)
	}
	var exported *themis.Event
	for index := range sink.events {
		if sink.events[index].Decision.PolicyOverride != nil {
			exported = &sink.events[index]
		}
	}
	if exported == nil {
		t.Fatal("override evidence was not exported")
	}
	override := exported.Decision.PolicyOverride
	if override.PolicyID != "browser-uploads" || override.PolicyVersion != "channel-test-v1" || override.ReasonCode != "user_override" {
		t.Fatalf("override evidence=%+v", override)
	}
	if override.JustificationSHA256 == "" || override.JustificationLength != len(justification) {
		t.Fatalf("justification digest missing: %+v", override)
	}
	raw, _ := json.Marshal(exported)
	if strings.Contains(string(raw), justification) {
		t.Fatal("raw justification must never be exported")
	}
	// A consumed warning cannot be reused.
	replayed := handler.resolveOverride(context.Background(), overrideMessage(justification))
	if replayed.Decision != nil && replayed.Decision.Action == "allow" {
		t.Fatal("consumed warnings must not allow a second override")
	}
}

func TestOverrideRejectsUnavailableNotAllowedAndMissingJustification(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	warnings := newBrowserWarningStore()
	handler := &browserObservationHandler{engine: engine, warnings: warnings}
	if response := handler.resolveOverride(context.Background(), overrideMessage("reason")); response.ReasonCode != "override_unavailable" {
		t.Fatalf("unknown attempt response=%+v", response)
	}
	policy := warnUploadPolicy()
	policy.OverrideAllowed = false
	warnTestAttempt(t, engine, warnings, policy)
	if response := handler.resolveOverride(context.Background(), overrideMessage("reason")); response.ReasonCode != "override_not_allowed" {
		t.Fatalf("not-allowed response=%+v", response)
	}
	warnTestAttempt(t, engine, warnings, warnUploadPolicy())
	if response := handler.resolveOverride(context.Background(), overrideMessage("   ")); response.ReasonCode != "justification_required" {
		t.Fatalf("missing justification response=%+v", response)
	}
}

func TestOverrideRejectsExpiredWarning(t *testing.T) {
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	warnings := newBrowserWarningStore()
	warnings.put(browserWarning{
		attemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", artifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679",
		provider: "gemini", artifactKind: "attachment", expires: time.Now().UTC().Add(-time.Minute),
		decision: browserproto.BrowserDecision{OverrideAllowed: true},
	})
	handler := &browserObservationHandler{engine: engine, warnings: warnings}
	if response := handler.resolveOverride(context.Background(), overrideMessage("reason")); response.ReasonCode != "override_unavailable" {
		t.Fatalf("expired response=%+v", response)
	}
}

func TestOverrideMessageRejectsContentFields(t *testing.T) {
	message := overrideMessage("reason")
	message.ContentSHA256 = strings.Repeat("a", 64)
	if err := browserproto.ValidateMessage(message); err == nil {
		t.Fatal("override messages must not carry content")
	}
}
