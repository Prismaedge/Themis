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
	"time"

	"github.com/Prismaedge/Themis/agent/themis"
)

type signedPolicyItem struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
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

type signedPolicyManifest struct {
	Version           string                    `json:"version"`
	Policies          []signedPolicyItem        `json:"policies"`
	Profiles          []signedConnectionProfile `json:"profiles"`
	ProfilesPayload   string                    `json:"profiles_payload"`
	ProfilesSignature string                    `json:"profiles_signature"`
	Payload           string                    `json:"payload"`
	Signature         string                    `json:"signature"`
}

func startPolicySync(ctx context.Context, engine *themis.Engine, browser *browserMediator, opts *agentFlags) {
	if opts.browserListen == "" || opts.gatewayProxy != "" || opts.managementURL == "" {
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
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-timer.C:
				if err := syncSignedPolicies(ctx, engine, browser, opts.managementURL, publicKey); err != nil {
					agentLog.Error("policy_sync_failed", "Signed policy synchronization failed", map[string]any{"component": "policy_sync", "reason": safePolicyError(err)})
				}
				timer.Reset(30 * time.Second)
			case <-ctx.Done():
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
	if err := browser.ApplyPolicies(manifest.Policies, manifest.Profiles); err != nil {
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
