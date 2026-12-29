// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Prismaedge/Themis/agent/internal/browserproto"
	"github.com/Prismaedge/Themis/agent/themis"
)

func navigationMessage(rawURL string) browserproto.Message {
	return browserproto.Message{
		SchemaVersion: 1, Type: "web_policy", AttemptID: "7e28b6c4-2d64-46ef-a4a9-6ea1e84a15d1", ArtifactID: "bdaf5570-c3cc-4a6d-a810-91d631b1b679",
		Provider: "browser", Action: "connect", ArtifactKind: "navigation", ExtensionVersion: "0.2.0", ExtensionID: "lgcmhecfokmbihbepahpgjkjgdhkddfk",
		URL: rawURL, Capability: "web_access",
	}
}

func navigationHandler(t *testing.T, sink *recordingBrowserSink, policies []themis.ChannelPolicy) *browserObservationHandler {
	t.Helper()
	engine, err := themis.NewEngine(themis.Options{Mode: "balanced", EndpointID: "endpoint-1", EndpointUser: `DOMAIN\analyst`, Sinks: []themis.EvidenceSink{sink}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(engine.Close)
	engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "observe", FailureMode: "fail_open", NavigationEnabled: true, DownloadsEnabled: true})
	if err := engine.SetChannelPolicies(policies, "navigation-v1"); err != nil {
		t.Fatal(err)
	}
	engine.SetPolicyHash("navigation-v1")
	return newBrowserObservationHandler(engine, nil).(*browserObservationHandler)
}

func TestNavigationEvidenceExportsProviderCategoriesWithoutExtraLookup(t *testing.T) {
	sink := &recordingBrowserSink{}
	logging := true
	calls := 0
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{{ID: "gambling-block", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"gambling"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging}})
	if err := handler.engine.SetURLVerdictProvider(navigationVerdictProviderFunc(func(context.Context, string) (themis.URLVerdict, error) {
		calls++
		return themis.URLVerdict{Provider: "test-provider", ProviderVersion: "v1", Categories: []string{"gambling"}, Confidence: 1, ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}, nil
	})); err != nil {
		t.Fatal(err)
	}
	response := handler.navigationResponse(context.Background(), navigationMessage("https://betting.example/"))
	if response.Decision == nil || response.Decision.Action != "block" || calls != 1 || len(sink.events) != 1 {
		t.Fatalf("response=%+v calls=%d events=%d", response, calls, len(sink.events))
	}
	event := sink.events[0]
	if len(event.Decision.DestinationCategories) != 1 || event.Decision.DestinationCategories[0] != "gambling" {
		t.Fatalf("categories=%+v", event.Decision.DestinationCategories)
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(encoded), `"destination_categories":["gambling"]`) || calls != 1 {
		t.Fatalf("event=%s calls=%d", encoded, calls)
	}
	if event.EventID != "browser-navigation:"+navigationMessage("").AttemptID || event.Decision.Findings[0].RuleID != "gambling-block" {
		t.Fatalf("event identity changed=%+v", event)
	}
}

func TestPassiveNavigationAuditExportsNormalizedBrowserIdentityWithoutGate(t *testing.T) {
	sink := &recordingBrowserSink{}
	logging := true
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{
		{ID: "outlook-audit", Channel: "web_access", Enabled: true, Action: "observe", Destinations: []string{"outlook.cloud.microsoft"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
	})
	message := navigationMessage("https://outlook.cloud.microsoft/")
	message.Capability = "web_access_audit"
	message.BrowserFamily, message.BrowserVersion = "Chrome", "143.0.0.0"
	response := handler.navigationResponse(context.Background(), message)
	if response.Decision == nil || response.Decision.Action != "observe" || len(sink.events) != 1 {
		t.Fatalf("response=%+v events=%d", response, len(sink.events))
	}
	sensor := sink.events[0].Decision.Sensor
	if sensor == nil || sensor.BrowserFamily != "Chrome" || sensor.BrowserVersion != "143.0.0.0" {
		t.Fatalf("browser metadata missing: %+v", sensor)
	}
	encoded := mustJSON(sink.events[0])
	for _, forbidden := range []string{"user_agent", "ip_address", "Mozilla/5.0"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("private browser or network data exported: %s", encoded)
		}
	}
}

func TestPassiveNavigationAuditNeverEnforcesBlockOrWarn(t *testing.T) {
	for _, action := range []string{"block", "warn"} {
		t.Run(action, func(t *testing.T) {
			sink := &recordingBrowserSink{}
			handler := navigationHandler(t, sink, []themis.ChannelPolicy{{ID: "enforcement", Channel: "web_access", Enabled: true, Action: action, Destinations: []string{"controlled.example"}, WarningText: "Controlled confirmation", MinimumAgentVersion: "0.1.26"}})
			message := navigationMessage("https://controlled.example/")
			message.Capability = "web_access_audit"
			response := handler.navigationResponse(context.Background(), message)
			if response.Decision == nil || response.Decision.Action != "allow" || len(sink.events) != 0 {
				t.Fatalf("passive Audit enforced or duplicated %s: response=%+v events=%d", action, response, len(sink.events))
			}
		})
	}
}

func TestActiveNavigationGateLeavesObserveAuditToPassivePath(t *testing.T) {
	sink := &recordingBrowserSink{}
	logging := true
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{
		{ID: "navigation-gate", Channel: "web_access", Enabled: true, Action: "block", Destinations: []string{"blocked.example"}, MinimumAgentVersion: "0.1.26"},
		{ID: "outlook-audit", Channel: "web_access", Enabled: true, Action: "observe", Destinations: []string{"outlook.cloud.microsoft"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
	})
	response := handler.navigationResponse(context.Background(), navigationMessage("https://outlook.cloud.microsoft/"))
	if response.Decision == nil || response.Decision.Action != "observe" || len(sink.events) != 0 {
		t.Fatalf("active gate duplicated passive Audit: response=%+v events=%d", response, len(sink.events))
	}
}

func TestNavigationEvidenceProviderCategoriesPreserveWarnAndObserve(t *testing.T) {
	for _, action := range []string{"warn", "observe"} {
		t.Run(action, func(t *testing.T) {
			sink := &recordingBrowserSink{}
			logging := true
			handler := navigationHandler(t, sink, []themis.ChannelPolicy{
				{ID: "gate", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"malicious"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
				{ID: "specific", Channel: "web_access", Enabled: true, Action: action, Destinations: []string{"specific.example"}, WarningText: "Controlled confirmation", OverrideAllowed: true, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
			})
			if err := handler.engine.SetURLVerdictProvider(navigationVerdictProviderFunc(func(context.Context, string) (themis.URLVerdict, error) {
				return themis.URLVerdict{Provider: "test-provider", ProviderVersion: "v1", Categories: []string{"gambling"}, Confidence: 1, ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}, nil
			})); err != nil {
				t.Fatal(err)
			}
			response := handler.navigationResponse(context.Background(), navigationMessage("https://specific.example/"))
			expectedEvents := 0
			if action == "warn" {
				expectedEvents = 1
			}
			if response.Decision == nil || response.Decision.Action != action || len(sink.events) != expectedEvents {
				t.Fatalf("response=%+v events=%d", response, len(sink.events))
			}
			if expectedEvents == 1 {
				event := sink.events[0]
				if event.Decision.Findings[0].Action != action || len(event.Decision.DestinationCategories) != 1 || event.Decision.DestinationCategories[0] != "gambling" {
					t.Fatalf("event changed=%+v", event)
				}
			}
		})
	}
}

func TestNavigationEvidenceExportsVerifiedUnknown(t *testing.T) {
	sink := &recordingBrowserSink{}
	logging := true
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{
		{ID: "category-lookup", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"malicious"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
		{ID: "unknown-destination", Channel: "web_access", Enabled: true, Action: "block", Destinations: []string{"unknown.example"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
	})
	if err := handler.engine.SetURLVerdictProvider(navigationVerdictProviderFunc(func(context.Context, string) (themis.URLVerdict, error) {
		return themis.URLVerdict{Provider: "test-provider", ProviderVersion: "v1", Categories: []string{"unknown"}, Confidence: 0, ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}, nil
	})); err != nil {
		t.Fatal(err)
	}
	response := handler.navigationResponse(context.Background(), navigationMessage("https://unknown.example/"))
	if response.Decision == nil || response.Decision.Action != "block" || len(sink.events) != 1 {
		t.Fatalf("response=%+v events=%d", response, len(sink.events))
	}
	categories := sink.events[0].Decision.DestinationCategories
	if len(categories) != 1 || categories[0] != "unknown" {
		t.Fatalf("verified unknown was not preserved: %+v", categories)
	}
}

func TestNavigationEvidenceOmitsCategoriesOnProviderError(t *testing.T) {
	sink := &recordingBrowserSink{}
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{{ID: "risk", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"malicious"}, MinimumAgentVersion: "0.1.26"}})
	if err := handler.engine.SetURLVerdictProvider(navigationVerdictProviderFunc(func(context.Context, string) (themis.URLVerdict, error) {
		return themis.URLVerdict{}, errors.New("provider unavailable")
	})); err != nil {
		t.Fatal(err)
	}
	_ = handler.navigationResponse(context.Background(), navigationMessage("https://unknown.example/"))
	if len(sink.events) != 1 || len(sink.events[0].Decision.DestinationCategories) != 0 {
		t.Fatalf("provider error exported categories: %+v", sink.events)
	}
	encoded, err := json.Marshal(sink.events[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "destination_categories") {
		t.Fatalf("empty categories serialized: %s", encoded)
	}
}

func TestNavigationBlockAndAskUseNativeSignedPolicy(t *testing.T) {
	sink := &recordingBrowserSink{}
	logging := true
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{
		{ID: "blocked-site", Channel: "web_access", Enabled: true, Action: "block", Destinations: []string{"blocked.example"}, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
		{ID: "ask-site", Channel: "web_access", Enabled: true, Action: "warn", Destinations: []string{"ask.example"}, WarningText: "Confirm this destination", OverrideAllowed: true, OverrideReasonRequired: true, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging},
	})
	blocked := handler.navigationResponse(context.Background(), navigationMessage("https://blocked.example/private?token=must-not-leak"))
	if blocked.Decision == nil || blocked.Decision.Action != "block" || blocked.Decision.PolicyID != "blocked-site" {
		t.Fatalf("blocked=%+v", blocked)
	}
	if len(sink.events) != 1 {
		t.Fatalf("events=%d", len(sink.events))
	}
	evidence, _ := json.Marshal(sink.events[0])
	if strings.Contains(string(evidence), "must-not-leak") || strings.Contains(string(evidence), "/private") || sink.events[0].Decision.Host != "blocked.example" {
		t.Fatalf("unsafe navigation evidence=%s", evidence)
	}
	if len(sink.events[0].Decision.DestinationCategories) != 0 || strings.Contains(string(evidence), "destination_categories") {
		t.Fatalf("explicit destination exported provider categories=%s", evidence)
	}
	asked := handler.navigationResponse(context.Background(), navigationMessage("https://ask.example/login"))
	if asked.Decision == nil || asked.Decision.Action != "warn" || !asked.Decision.OverrideAllowed {
		t.Fatalf("asked=%+v", asked)
	}
	override := navigationMessage("")
	override.Type, override.URL, override.Capability, override.Justification = "override", "", "", "Approved change ticket"
	allowed := handler.resolveOverride(context.Background(), override)
	if allowed.Decision == nil || allowed.Decision.Action != "allow" || allowed.Decision.ReasonCode != "override_accepted" {
		t.Fatalf("override=%+v", allowed)
	}
	if len(sink.events) != 3 || sink.events[2].Decision.PolicyOverride == nil || strings.Contains(mustJSON(sink.events[2]), "Approved change ticket") {
		t.Fatalf("unsafe override events=%d", len(sink.events))
	}
	replayed := handler.resolveOverride(context.Background(), override)
	if replayed.ReasonCode != "override_unavailable" {
		t.Fatalf("replayed override=%+v", replayed)
	}
}

func TestNavigationLoggingDisabledSuppressesDecisionAndOverrideEvidence(t *testing.T) {
	sink := &recordingBrowserSink{}
	logging := false
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{{ID: "private-ask", Channel: "web_access", Enabled: true, Action: "warn", Destinations: []string{"ask.example"}, WarningText: "Confirm", OverrideAllowed: true, MinimumAgentVersion: "0.1.26", LoggingEnabled: &logging}})
	response := handler.navigationResponse(context.Background(), navigationMessage("https://ask.example/"))
	if response.Decision.Action != "warn" || len(sink.events) != 0 {
		t.Fatalf("response=%+v events=%d", response, len(sink.events))
	}
	override := navigationMessage("")
	override.Type, override.URL, override.Capability = "override", "", ""
	allowed := handler.resolveOverride(context.Background(), override)
	if allowed.Decision == nil || allowed.Decision.Action != "allow" || len(sink.events) != 0 {
		t.Fatalf("override=%+v events=%d", allowed, len(sink.events))
	}
}

func TestNavigationRejectsContentAndUntrustedVerdictFields(t *testing.T) {
	message := navigationMessage("https://example.com/")
	if err := browserproto.ValidateMessage(message); err != nil {
		t.Fatal(err)
	}
	message.ContentBase64 = "c2Vuc2l0aXZl"
	if err := browserproto.ValidateMessage(message); err == nil {
		t.Fatal("navigation accepted content")
	}
	message = navigationMessage("https://example.com/")
	message.URL = "https://user:password@example.com/"
	if err := browserproto.ValidateMessage(message); err == nil {
		t.Fatal("navigation accepted URL credentials")
	}
}

func TestNavigationGateOnlyEnabledForBlockingOrAskRules(t *testing.T) {
	handler := navigationHandler(t, &recordingBrowserSink{}, []themis.ChannelPolicy{{ID: "observe", Channel: "web_access", Enabled: true, Action: "observe", MinimumAgentVersion: "0.1.26"}})
	if handler.engine.NavigationGateEnabled() {
		t.Fatal("observe-only policy enabled interception")
	}
	if err := handler.engine.SetChannelPolicies([]themis.ChannelPolicy{{ID: "block", Channel: "web_access", Enabled: true, Action: "block", MinimumAgentVersion: "0.1.26"}}, "navigation-v2"); err != nil {
		t.Fatal(err)
	}
	handler.engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "observe", FailureMode: "fail_open", NavigationEnabled: false})
	if handler.engine.NavigationGateEnabled() {
		t.Fatal("blocking policy bypassed the disabled rollout gate")
	}
	handler.engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "observe", FailureMode: "fail_open", NavigationEnabled: true})
	if !handler.engine.NavigationGateEnabled() {
		t.Fatal("blocking policy did not enable interception after rollout opt-in")
	}
}

func TestNavigationUnknownUsesSignedFailureMode(t *testing.T) {
	handler := navigationHandler(t, &recordingBrowserSink{}, []themis.ChannelPolicy{{ID: "risk", Channel: "web_access", Enabled: true, Action: "block", RiskCategories: []string{"malicious"}, MinimumAgentVersion: "0.1.26"}})
	handler.engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "observe", FailureMode: "fail_closed", NavigationEnabled: true, DownloadsEnabled: true})
	response := handler.navigationResponse(context.Background(), navigationMessage("https://unknown.example/"))
	if response.Decision == nil || response.Decision.Action != "block" || response.URLVerdict == nil || response.URLVerdict.Status != "unknown" {
		t.Fatalf("response=%+v", response)
	}
	if response.Decision.ExpiresAt.Before(time.Now().UTC()) {
		t.Fatal("unknown verdict has no valid decision expiry")
	}
}

func TestPasswordReuseRequiresVerifiedLocalComparison(t *testing.T) {
	sink := &recordingBrowserSink{}
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{{ID: "reuse-block", Channel: "password_reuse", Enabled: true, Action: "block", ProtectedDestinations: []string{"login.corp.example"}, MinimumAgentVersion: "0.1.26"}})
	message := navigationMessage("https://personal.example/login")
	message.Capability, message.Action, message.ReuseVerified = "password_reuse", "submit", true
	response := handler.navigationResponse(context.Background(), message)
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.PolicyID != "reuse-block" {
		t.Fatalf("response=%+v", response)
	}
	if len(sink.events) != 1 || sink.events[0].Decision.Sensor.EventType != "password_reuse.submit" {
		t.Fatalf("events=%+v", sink.events)
	}
	if strings.Contains(mustJSON(sink.events[0]), "Local salted-verifier") == false {
		t.Fatal("password verifier coverage is missing")
	}
	message.ReuseVerified = false
	if err := browserproto.ValidateMessage(message); err == nil {
		t.Fatal("unverified password reuse signal accepted")
	}
}

func TestSecureBrowsingConfigurationIsProjected(t *testing.T) {
	handler := navigationHandler(t, &recordingBrowserSink{}, []themis.ChannelPolicy{{ID: "secure", Channel: "password_reuse", Enabled: true, Action: "warn", ProtectedDestinations: []string{"login.corp.example"}, SafeSearch: func() *bool { value := true; return &value }(), IncognitoMode: "disable", MinimumAgentVersion: "0.1.26", WarningText: "Confirm"}})
	message := navigationMessage("")
	message.Type, message.URL, message.Capability = "config", "", ""
	response := browserproto.Response{}
	handler.decorate(&response, message)
	if response.SecureBrowsing == nil || response.SecureBrowsing.PasswordReuseAction != "warn" || !response.SecureBrowsing.SafeSearch || response.SecureBrowsing.IncognitoMode != "disable" {
		t.Fatalf("secure browsing=%+v", response.SecureBrowsing)
	}
}

func TestFileDownloadUsesMetadataPolicyWithoutClaimingContentInspection(t *testing.T) {
	sink := &recordingBrowserSink{}
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{{ID: "exe-download", Channel: "browser_download", Enabled: true, Action: "block", FileExtensions: []string{".exe"}, MinimumAgentVersion: "0.1.26"}})
	message := navigationMessage("https://files.example/setup.exe")
	message.Capability, message.Action, message.FileExtension, message.DeclaredSize = "file_download", "download", ".exe", 2048
	response := handler.navigationResponse(context.Background(), message)
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.PolicyID != "exe-download" {
		t.Fatalf("response=%+v", response)
	}
	if len(sink.events) != 1 || sink.events[0].Decision.Direction != themis.DirectionInbound || sink.events[0].Decision.Coverage.ContentInspected || !strings.Contains(sink.events[0].Decision.Coverage.Note, "content not inspected") {
		t.Fatalf("events=%+v", sink.events)
	}
}

func TestNavigationAndDownloadEvaluationHonorRolloutDisablement(t *testing.T) {
	sink := &recordingBrowserSink{}
	handler := navigationHandler(t, sink, []themis.ChannelPolicy{
		{ID: "block-site", Channel: "web_access", Enabled: true, Action: "block", Destinations: []string{"blocked.example"}, MinimumAgentVersion: "0.1.26"},
		{ID: "block-download", Channel: "browser_download", Enabled: true, Action: "block", MinimumAgentVersion: "0.1.26"},
	})
	handler.engine.SetBrowserPolicy(themis.BrowserPolicy{Action: "observe", FailureMode: "fail_closed", NavigationEnabled: false, DownloadsEnabled: false})
	navigation := handler.navigationResponse(context.Background(), navigationMessage("https://blocked.example/"))
	if navigation.Decision == nil || navigation.Decision.Action != "allow" || navigation.Decision.ReasonCode != "navigation_enforcement_disabled" {
		t.Fatalf("navigation=%+v", navigation)
	}
	downloadMessage := navigationMessage("https://blocked.example/file.exe")
	downloadMessage.Capability, downloadMessage.Action = "file_download", "download"
	download := handler.navigationResponse(context.Background(), downloadMessage)
	if download.Decision == nil || download.Decision.Action != "allow" || download.Decision.ReasonCode != "download_enforcement_disabled" {
		t.Fatalf("download=%+v", download)
	}
	if len(sink.events) != 0 {
		t.Fatalf("disabled interception produced events=%d", len(sink.events))
	}
}

type navigationVerdictProviderFunc func(context.Context, string) (themis.URLVerdict, error)

func (f navigationVerdictProviderFunc) LookupURL(ctx context.Context, rawURL string) (themis.URLVerdict, error) {
	return f(ctx, rawURL)
}

func TestCombinedNavigationEvaluatesZeroPhishingWithSharedVerdictCache(t *testing.T) {
	calls := 0
	provider := navigationVerdictProviderFunc(func(context.Context, string) (themis.URLVerdict, error) {
		calls++
		return themis.URLVerdict{Provider: "test-reputation", ProviderVersion: "v1", Categories: []string{"phishing"}, Confidence: 1, ExpiresAt: time.Now().UTC().Add(15 * time.Minute)}, nil
	})
	handler := navigationHandler(t, &recordingBrowserSink{}, []themis.ChannelPolicy{
		{ID: "allow-access", Priority: 1, Channel: "web_access", Enabled: true, Action: "off", MinimumAgentVersion: "0.1.26"},
		{ID: "phishing-block", Priority: 2, Channel: "phishing_protection", Enabled: true, Action: "block", RiskCategories: []string{"phishing"}, MinimumAgentVersion: "0.1.26"},
	})
	if err := handler.engine.SetURLVerdictProvider(provider); err != nil {
		t.Fatal(err)
	}
	message := navigationMessage("https://phishing.example/")
	message.Capability = "navigation"
	response := handler.navigationResponse(context.Background(), message)
	if response.Decision == nil || response.Decision.Action != "block" || response.Decision.PolicyID != "phishing-block" {
		t.Fatalf("response=%+v", response)
	}
	if calls != 1 {
		t.Fatalf("provider calls=%d; shared cache was not reused", calls)
	}
}
