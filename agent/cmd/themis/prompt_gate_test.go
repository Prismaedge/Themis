package main

import (
	"context"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/themis"
)

func promptChannelPolicy(action string) themis.ChannelPolicy {
	return themis.ChannelPolicy{
		ID: "browser-prompts", Name: "AI browser prompts", Channel: "browser_prompt", Enabled: true, Action: action,
		WarningText:     "Sensitive content may be submitted to an AI provider.",
		OverrideAllowed: true, OverrideReasonRequired: true, MinimumAgentVersion: "0.1.18",
	}
}

func promptTestAttempt(t *testing.T, engine *themis.Engine, warnings *browserWarningStore, policies ...themis.ChannelPolicy) browserproto.Response {
	t.Helper()
	if len(policies) > 0 {
		if err := engine.SetChannelPolicies(policies, "prompt-test-v1"); err != nil {
			t.Fatal(err)
		}
	}
	content := []byte("Evaluate this synthetic security fixture: AWS access key AKIAIOSFODNN7EXAMPLE and sample SSN 123-45-6789.")
	message := browserTestMessage()
	message.ArtifactKind = "prompt"
	message.Action = "submit"
	message.MediaType = "text/plain"
	message.DeclaredSize = len(content)
	return completeBrowserObservationWithWarnings(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()}, warnings)
}

func newPromptTestEngine(t *testing.T) *themis.Engine {
	t.Helper()
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{&recordingBrowserSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { engine.Close() })
	return engine
}

func TestPromptWarnPolicyHoldsSubmission(t *testing.T) {
	engine := newPromptTestEngine(t)
	warnings := newBrowserWarningStore()
	response := promptTestAttempt(t, engine, warnings, promptChannelPolicy("warn"))
	decision := response.Decision
	if decision == nil || decision.Action != "warn" || decision.AllowContinue {
		t.Fatalf("decision=%+v", decision)
	}
	if decision.PolicyID != "browser-prompts" || decision.WarningText == "" || !decision.OverrideAllowed {
		t.Fatalf("prompt warn metadata missing: %+v", decision)
	}
	if err := decision.Validate(); err != nil {
		t.Fatalf("prompt warn decision must validate: %v", err)
	}
	warning, ok := warnings.take("7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", time.Now().UTC())
	if !ok || warning.artifactKind != "prompt" {
		t.Fatalf("prompt warning not retained: %+v ok=%v", warning, ok)
	}
}

func hkidPromptTestAttempt(t *testing.T, engine *themis.Engine, warnings *browserWarningStore, policy themis.ChannelPolicy, text string) browserproto.Response {
	t.Helper()
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{policy}, "hkid-prompt-test-v1"); err != nil {
		t.Fatal(err)
	}
	message := browserTestMessage()
	message.ArtifactKind = "prompt"
	message.Action = "submit"
	message.MediaType = "text/plain"
	message.DeclaredSize = len(text)
	return completeBrowserObservationWithWarnings(context.Background(), engine, CompletedAttempt{Message: message, Content: []byte(text), StartedAt: time.Now(), EndedAt: time.Now()}, warnings)
}

func TestPromptHKIDAskRequiresFourChecksumValidMatches(t *testing.T) {
	policy := themis.ChannelPolicy{
		ID: "hkid-bulk-ask", Name: "HKID bulk submission confirmation", Channel: "browser_prompt", Enabled: true, Action: "warn",
		ActivityActions: []string{"submit"}, EntityCategories: []string{"HKID"}, Providers: []string{"gemini"}, MinimumMatchCount: 4,
		WarningText:     "Four or more valid Hong Kong identity card numbers were detected. Confirm before submitting this content.",
		OverrideAllowed: true, OverrideReasonRequired: false, MinimumAgentVersion: "0.1.24",
	}
	tests := []struct {
		name  string
		text  string
		warn  bool
		count int
	}{
		{name: "three valid identifiers", text: "Synthetic fixtures: A123456(3), AB1234569, A000002(A).", count: 3},
		{name: "four valid identifiers", text: "Synthetic fixtures: A123456(3), AB1234569, A000002(A), z614055(7).", warn: true, count: 4},
		{name: "invalid fourth checksum", text: "Synthetic fixtures: A123456(3), AB1234569, A000002(A), A123456(7).", count: 3},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sink := &recordingBrowserSink{}
			engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{sink}})
			if err != nil {
				t.Fatal(err)
			}
			defer engine.Close()
			response := hkidPromptTestAttempt(t, engine, newBrowserWarningStore(), policy, test.text)
			if test.warn {
				if response.Decision == nil || response.Decision.Action != "warn" || response.Decision.AllowContinue || response.Decision.OverrideReasonRequired {
					t.Fatalf("HKID Ask decision=%+v", response.Decision)
				}
			} else if response.Decision != nil {
				t.Fatalf("below-threshold prompt unexpectedly matched: %+v", response.Decision)
			}
			if len(sink.events) != 1 {
				t.Fatalf("exported events=%d", len(sink.events))
			}
			count := 0
			for _, finding := range sink.events[0].Decision.Findings {
				if finding.RuleID == "Hong Kong Identity Card" {
					count = finding.MatchCount
				}
			}
			if count != test.count {
				t.Fatalf("privacy-safe HKID match count=%d, want %d", count, test.count)
			}
		})
	}
}

func TestPromptBlockPolicyBlocksSubmission(t *testing.T) {
	engine := newPromptTestEngine(t)
	response := promptTestAttempt(t, engine, newBrowserWarningStore(), promptChannelPolicy("block"))
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.AllowContinue {
		t.Fatalf("decision=%+v", response.Decision)
	}
}

func TestPromptPastePolicyBlocksHeldPaste(t *testing.T) {
	engine := newPromptTestEngine(t)
	policy := promptChannelPolicy("block")
	policy.EventType = "paste"
	policy.ActivityActions = []string{"paste"}
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{policy}, "paste-test-v1"); err != nil {
		t.Fatal(err)
	}
	content := []byte("Evaluate this synthetic security fixture: AWS access key AKIAIOSFODNN7EXAMPLE and sample SSN 123-45-6789.")
	message := browserTestMessage()
	message.ArtifactKind = "prompt"
	message.Action = "paste"
	message.MediaType = "text/plain"
	message.DeclaredSize = len(content)
	response := completeBrowserObservationWithWarnings(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()}, newBrowserWarningStore())
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.AllowContinue {
		t.Fatalf("paste decision=%+v", response.Decision)
	}
}

func TestPromptWithoutMatchingPolicyHasNoDecision(t *testing.T) {
	engine := newPromptTestEngine(t)
	response := promptTestAttempt(t, engine, newBrowserWarningStore())
	if response.Decision != nil {
		t.Fatalf("unmatched prompt must keep observe-only behavior: %+v", response.Decision)
	}
	response = promptTestAttempt(t, engine, newBrowserWarningStore(), promptChannelPolicy("observe"))
	if response.Decision == nil || response.Decision.Action != "observe" || !response.Decision.AllowContinue {
		t.Fatalf("audit prompt decision=%+v", response.Decision)
	}
}

func TestPromptGateProjection(t *testing.T) {
	engine := newPromptTestEngine(t)
	if engine.PromptGateHold() {
		t.Fatal("no channel policies must not hold submission")
	}
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{promptChannelPolicy("observe"), warnUploadPolicy()}, "gate-v1"); err != nil {
		t.Fatal(err)
	}
	if engine.PromptGateHold() {
		t.Fatal("observe prompt policy and upload warn policy must not hold submission")
	}
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{promptChannelPolicy("warn")}, "gate-v2"); err != nil {
		t.Fatal(err)
	}
	if !engine.PromptGateHold() {
		t.Fatal("enabled prompt warn policy must hold submission")
	}
	disabled := promptChannelPolicy("block")
	disabled.Enabled = false
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{disabled}, "gate-v3"); err != nil {
		t.Fatal(err)
	}
	if engine.PromptGateHold() {
		t.Fatal("disabled prompt policy must not hold submission")
	}
}

func TestPromptOverrideAcceptsJustifiedContinuation(t *testing.T) {
	sink := &recordingBrowserSink{}
	engine, err := themis.NewEngine(themis.Options{Mode: "audit", Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	defer engine.Close()
	warnings := newBrowserWarningStore()
	promptTestAttempt(t, engine, warnings, promptChannelPolicy("warn"))
	handler := &browserObservationHandler{engine: engine, warnings: warnings}
	message := overrideMessage("approved prompt for support ticket CS-2048")
	message.ArtifactKind = "prompt"
	message.Action = "submit"
	message.MediaType = "text/plain"
	response := handler.resolveOverride(context.Background(), message)
	if response.Decision == nil || response.Decision.Action != "allow" || response.Decision.ReasonCode != "override_accepted" {
		t.Fatalf("prompt override response=%+v", response)
	}
}

func TestPromptCopyPolicyBlocksHeldCopy(t *testing.T) {
	engine := newPromptTestEngine(t)
	policy := promptChannelPolicy("block")
	policy.EventType = "copy"
	policy.ActivityActions = []string{"copy"}
	if err := engine.SetChannelPolicies([]themis.ChannelPolicy{policy}, "copy-test-v1"); err != nil {
		t.Fatal(err)
	}
	content := []byte("Evaluate this synthetic security fixture: AWS access key AKIAIOSFODNN7EXAMPLE and sample SSN 123-45-6789.")
	message := browserTestMessage()
	message.ArtifactKind = "prompt"
	message.Action = "copy"
	message.MediaType = "text/plain"
	message.DeclaredSize = len(content)
	response := completeBrowserObservationWithWarnings(context.Background(), engine, CompletedAttempt{Message: message, Content: content, StartedAt: time.Now(), EndedAt: time.Now()}, newBrowserWarningStore())
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.AllowContinue {
		t.Fatalf("copy decision=%+v", response.Decision)
	}
}
