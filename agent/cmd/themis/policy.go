// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

type signedPolicyItem struct {
	ID                string `json:"id"`
	Enabled           bool   `json:"enabled"`
	Action            string `json:"action"`
	BrowserContinue   *bool  `json:"browser_continue,omitempty"`
	BrowserFailClosed *bool  `json:"browser_fail_closed,omitempty"`
}

type signedConnectionProfile struct {
	ID                string   `json:"id"`
	Provider          string   `json:"provider"`
	Enabled           bool     `json:"enabled"`
	BypassDomains     []string `json:"bypass_domains"`
	BypassURLs        []string `json:"bypass_urls"`
	InspectionMode    string   `json:"inspection_mode"`
	InspectionDomains []string `json:"inspection_domains"`
	InspectionURLs    []string `json:"inspection_urls"`
}

type signedBrowserSensor struct {
	InspectionFailureMode  string `json:"inspection_failure_mode"`
	NavigationEnforcement  bool   `json:"navigation_enforcement_enabled"`
	DownloadEnforcement    bool   `json:"download_enforcement_enabled"`
	URLVerdictRelayEnabled bool   `json:"url_verdict_relay_enabled"`
	URLVerdictCacheDays    int    `json:"url_verdict_cache_days"`
	URLVerdictAllowStale   *bool  `json:"url_verdict_allow_stale"`
}

type signedPolicyManifest struct {
	Version                     string                         `json:"version"`
	Policies                    []signedPolicyItem             `json:"policies"`
	Profiles                    []signedConnectionProfile      `json:"profiles"`
	ProfilesPayload             string                         `json:"profiles_payload"`
	ProfilesSignature           string                         `json:"profiles_signature"`
	ChannelPoliciesPayload      string                         `json:"channel_policies_payload"`
	ChannelPoliciesSignature    string                         `json:"channel_policies_signature"`
	BrowserSensor               *signedBrowserSensor           `json:"browser_sensor"`
	BrowserSensorPayload        string                         `json:"browser_sensor_payload"`
	BrowserSensorSignature      string                         `json:"browser_sensor_signature"`
	SemanticAnalysis            *themis.SemanticAnalysisPolicy `json:"semantic_analysis"`
	SemanticAnalysisPayload     string                         `json:"semantic_analysis_payload"`
	SemanticAnalysisSignature   string                         `json:"semantic_analysis_signature"`
	URLVerdictRevision          uint64                         `json:"url_verdict_revision,omitempty"`
	URLVerdictRevisionPayload   string                         `json:"url_verdict_revision_payload,omitempty"`
	URLVerdictRevisionSignature string                         `json:"url_verdict_revision_signature,omitempty"`
	Payload                     string                         `json:"payload"`
	Signature                   string                         `json:"signature"`
}

func reviewedRevisionFromManifest(manifest signedPolicyManifest, publicKey ed25519.PublicKey) (uint64, error) {
	if manifest.URLVerdictRevisionPayload == "" && manifest.URLVerdictRevisionSignature == "" && manifest.URLVerdictRevision == 0 {
		return 0, nil
	}
	expected := fmt.Sprintf("%s\n%d", manifest.Version, manifest.URLVerdictRevision)
	if manifest.URLVerdictRevisionPayload != expected {
		return 0, fmt.Errorf("signed URL verdict revision payload mismatch")
	}
	signature, err := base64.StdEncoding.DecodeString(manifest.URLVerdictRevisionSignature)
	if err != nil {
		return 0, err
	}
	if !ed25519.Verify(publicKey, []byte(manifest.URLVerdictRevisionPayload), signature) {
		return 0, fmt.Errorf("signed URL verdict revision verification failed")
	}
	return manifest.URLVerdictRevision, nil
}

type browserPolicyProjection struct {
	Action        string
	AllowContinue bool
	FailClosed    bool
}

func browserPolicyFor(policies []signedPolicyItem) browserPolicyProjection {
	projected := browserPolicyProjection{Action: "observe"}
	for _, policy := range policies {
		if policy.ID != "secret-egress" || !policy.Enabled {
			continue
		}
		projected.Action = policy.Action
		if policy.BrowserContinue != nil {
			projected.AllowContinue = *policy.BrowserContinue
		}
		if policy.BrowserFailClosed != nil {
			projected.FailClosed = *policy.BrowserFailClosed
		}
	}
	return projected
}

func startPolicySync(ctx context.Context, engine *themis.Engine, browser *browserMediator, opts *agentFlags) {
	// Browser-local verdict policy still applies when network mediation is
	// delegated to the central gateway or no local Pipelock listener is enabled.
	if opts.managementURL == "" {
		return
	}
	keyPath := opts.updatePublicKey
	if keyPath == "" {
		keyPath = filepath.Join(os.Getenv("ProgramData"), "Themis", "update-public.pem")
	}
	if _, err := os.Stat(keyPath); err != nil {
		return
	}
	publicKey, err := readUpdatePublicKey(keyPath)
	if err != nil {
		agentLog.Error("policy_key_invalid", "Unable to load signed policy key", map[string]any{"component": "policy_sync"})
		return
	}
	go func() {
		for {
			if err := syncSignedPolicies(ctx, engine, browser, opts.managementURL, publicKey); err != nil {
				engine.SetPolicySyncStatus("failed")
				agentLog.Error("policy_sync_failed", "Signed policy synchronization failed", map[string]any{"component": "policy_sync", "reason": safePolicyError(err)})
			} else {
				engine.SetPolicySyncStatus("current")
			}
			timer := time.NewTimer(30 * time.Second)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
	}()
}

func syncSignedPolicies(ctx context.Context, engine *themis.Engine, browser *browserMediator, managementURL string, publicKey ed25519.PublicKey) error {
	endpoint := managementEndpointURL(managementURL, "/api/policies/signed")
	var manifest signedPolicyManifest
	if err := getAuthenticatedJSON(ctx, endpoint, &manifest); err != nil {
		return err
	}
	if manifest.Version == engine.PolicyHash() {
		return nil
	}
	expectedPayload := manifest.Version + "\n" + mustJSON(manifest.Policies)
	if manifest.Payload != expectedPayload {
		return fmt.Errorf("signed policy payload mismatch")
	}
	signature, err := base64.StdEncoding.DecodeString(manifest.Signature)
	if err != nil {
		return err
	}
	if !ed25519.Verify(publicKey, []byte(manifest.Payload), signature) {
		return fmt.Errorf("signed policy verification failed")
	}
	if manifest.ProfilesPayload != "" {
		expectedProfilesPayload := manifest.Version + "\n" + mustJSON(manifest.Profiles)
		if manifest.ProfilesPayload != expectedProfilesPayload {
			return fmt.Errorf("signed connection profile payload mismatch")
		}
		profileSignature, err := base64.StdEncoding.DecodeString(manifest.ProfilesSignature)
		if err != nil {
			return err
		}
		if !ed25519.Verify(publicKey, []byte(manifest.ProfilesPayload), profileSignature) {
			return fmt.Errorf("signed connection profile verification failed")
		}
	}
	browserPolicy := themis.BrowserPolicy{Action: browserPolicyFor(manifest.Policies).Action, FailureMode: "fail_open", URLVerdictCacheDays: 30, URLVerdictAllowStale: true}
	reviewedRevision, err := reviewedRevisionFromManifest(manifest, publicKey)
	if err != nil {
		return err
	}
	browserPolicy.URLVerdictRevision = reviewedRevision
	if manifest.BrowserSensorPayload != "" {
		if manifest.BrowserSensor == nil {
			return fmt.Errorf("signed browser sensor payload missing settings")
		}
		expectedBrowserPayload := manifest.Version + "\n" + mustJSON(manifest.BrowserSensor)
		if manifest.BrowserSensorPayload != expectedBrowserPayload {
			return fmt.Errorf("signed browser sensor payload mismatch")
		}
		browserSignature, err := base64.StdEncoding.DecodeString(manifest.BrowserSensorSignature)
		if err != nil {
			return err
		}
		if !ed25519.Verify(publicKey, []byte(manifest.BrowserSensorPayload), browserSignature) {
			return fmt.Errorf("signed browser sensor verification failed")
		}
		if manifest.BrowserSensor.InspectionFailureMode != "fail_open" && manifest.BrowserSensor.InspectionFailureMode != "fail_closed" {
			return fmt.Errorf("invalid browser sensor failure mode")
		}
		browserPolicy.FailureMode = manifest.BrowserSensor.InspectionFailureMode
		browserPolicy.NavigationEnabled = manifest.BrowserSensor.NavigationEnforcement
		browserPolicy.DownloadsEnabled = manifest.BrowserSensor.DownloadEnforcement
		if manifest.BrowserSensor.URLVerdictCacheDays != 0 {
			if manifest.BrowserSensor.URLVerdictCacheDays < 1 || manifest.BrowserSensor.URLVerdictCacheDays > 30 {
				return fmt.Errorf("invalid URL verdict cache retention")
			}
			browserPolicy.URLVerdictCacheDays = manifest.BrowserSensor.URLVerdictCacheDays
		}
		if manifest.BrowserSensor.URLVerdictAllowStale != nil {
			browserPolicy.URLVerdictAllowStale = *manifest.BrowserSensor.URLVerdictAllowStale
		}
	}
	semanticPolicy := themis.SemanticAnalysisPolicy{
		Configured: true, Enabled: false, ContentMode: "redacted", MaxTextBytes: 256 * 1024,
		RetentionSeconds: 3600, Engines: []string{"presidio", "ai_guardrail"},
	}
	if manifest.SemanticAnalysisPayload != "" {
		if manifest.SemanticAnalysis == nil {
			return fmt.Errorf("signed semantic analysis payload missing settings")
		}
		expectedSemanticPayload := manifest.Version + "\n" + mustJSON(manifest.SemanticAnalysis)
		if manifest.SemanticAnalysisPayload != expectedSemanticPayload {
			return fmt.Errorf("signed semantic analysis payload mismatch")
		}
		semanticSignature, err := base64.StdEncoding.DecodeString(manifest.SemanticAnalysisSignature)
		if err != nil {
			return err
		}
		if !ed25519.Verify(publicKey, []byte(manifest.SemanticAnalysisPayload), semanticSignature) {
			return fmt.Errorf("signed semantic analysis verification failed")
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(manifest.SemanticAnalysisPayload, manifest.Version+"\n")), &semanticPolicy); err != nil {
			return fmt.Errorf("signed semantic analysis payload invalid")
		}
		semanticPolicy.Configured = true
	}
	var channelPolicies []themis.ChannelPolicy
	if manifest.ChannelPoliciesPayload != "" {
		// Verify the signature over the exact payload bytes the server signed.
		// Re-marshaling would risk HTML-escaping differences in warning text.
		prefix := manifest.Version + "\n"
		if !strings.HasPrefix(manifest.ChannelPoliciesPayload, prefix) {
			return fmt.Errorf("signed channel policy payload mismatch")
		}
		channelSignature, err := base64.StdEncoding.DecodeString(manifest.ChannelPoliciesSignature)
		if err != nil {
			return err
		}
		if !ed25519.Verify(publicKey, []byte(manifest.ChannelPoliciesPayload), channelSignature) {
			return fmt.Errorf("signed channel policy verification failed")
		}
		if err := json.Unmarshal([]byte(strings.TrimPrefix(manifest.ChannelPoliciesPayload, prefix)), &channelPolicies); err != nil {
			return fmt.Errorf("signed channel policy payload invalid")
		}
		// Validate before any state change so a rejected policy set keeps the
		// previously active configuration.
		if err := themis.ValidateChannelPolicies(channelPolicies); err != nil {
			return err
		}
	}
	if err := browser.ApplyPolicies(manifest.Policies, manifest.Profiles); err != nil {
		return err
	}
	if channelPolicies != nil {
		if err := engine.SetChannelPolicies(channelPolicies, manifest.Version); err != nil {
			return err
		}
		if err := applyIncognitoPolicy(engine.SecureBrowsingSettings().IncognitoMode); err != nil {
			return fmt.Errorf("apply secure browsing browser policy: %w", err)
		}
	}
	engine.SetBrowserPolicy(browserPolicy)
	if manifest.BrowserSensorPayload != "" {
		if manifest.BrowserSensor.URLVerdictRelayEnabled {
			client, err := managementHTTPClient(managementURL, 10*time.Second)
			if err != nil {
				return fmt.Errorf("configure URL verdict SIC relay: %w", err)
			}
			provider := &themis.HTTPURLVerdictProvider{Endpoint: managementEndpointURL(managementURL, "/api/url-verdict/lookup"), BearerToken: os.Getenv("THEMIS_MANAGEMENT_TOKEN"), Client: client, Scope: os.Getenv("THEMIS_URL_VERDICT_SCOPE")}
			if err := engine.SetURLVerdictProvider(provider); err != nil {
				return fmt.Errorf("activate URL verdict relay: %w", err)
			}
		} else if strings.TrimSpace(os.Getenv("THEMIS_URL_VERDICT_URL")) == "" {
			if err := engine.SetURLVerdictProvider(nil); err != nil {
				return err
			}
		}
	}
	if err := engine.SetSemanticAnalysisPolicy(semanticPolicy); err != nil {
		return err
	}
	engine.SetPolicyHash(manifest.Version)
	agentLog.Info("policy_applied", "Signed policy applied with Pipelock hot reload", map[string]any{"component": "policy_sync", "version": manifest.Version})
	return nil
}

func mustJSON(value any) string {
	data, _ := json.Marshal(value)
	return string(data)
}
