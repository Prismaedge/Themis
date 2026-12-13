// Copyright 2026 Prismaedge
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type agentUpdateManifest struct {
	Version   string `json:"version"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Signature string `json:"signature"`
	Payload   string `json:"payload"`
}

func startAgentUpdater(ctx context.Context, opts *agentFlags) {
	if runtime.GOOS != "windows" || opts.managementURL == "" {
		return
	}
	keyPath := opts.updatePublicKey
	if keyPath == "" {
		keyPath = filepath.Join(os.Getenv("ProgramData"), "Themis", "update-public.pem")
	}
	if _, err := os.Stat(keyPath); err != nil {
		agentLog.Info("update_disabled", "No pinned agent update key is installed", map[string]any{"component": "updater"})
		return
	}
	go func() {
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		for {
			select {
			case <-timer.C:
				if err := checkAgentUpdate(ctx, opts.managementURL, keyPath); err != nil {
					agentLog.Error("update_failed", "Agent update check failed", map[string]any{"component": "updater"})
				}
				timer.Reset(5 * time.Minute)
			case <-ctx.Done():
				return
			}
		}
	}()
}

func checkAgentUpdate(ctx context.Context, managementURL, keyPath string) error {
	manifest, err := fetchUpdateManifest(ctx, managementURL)
	if err != nil {
		return err
	}
	if !versionNewer(manifest.Version, agentVersion) {
		return nil
	}
	publicKey, err := readUpdatePublicKey(keyPath)
	if err != nil {
		return err
	}
	if err := verifyUpdateManifest(manifest, publicKey); err != nil {
		return err
	}
	staged, err := downloadUpdateBinary(ctx, managementURL, manifest)
	if err != nil {
		return err
	}
	agentLog.Info("update_staged", "Signed agent update staged", map[string]any{"component": "updater", "version": manifest.Version})
	return launchUpdateHelper(staged)
}

func fetchUpdateManifest(ctx context.Context, managementURL string) (*agentUpdateManifest, error) {
	endpoint := managementEndpointURL(managementURL, "/api/agent/manifest")
	var manifest agentUpdateManifest
	if err := getAuthenticatedJSON(ctx, endpoint, &manifest); err != nil {
		return nil, err
	}
	return &manifest, nil
}

func getAuthenticatedJSON(ctx context.Context, endpoint string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	if token := os.Getenv("THEMIS_MANAGEMENT_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client, err := managementHTTPClient(endpoint, 10*time.Second)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("update endpoint returned HTTP %d", resp.StatusCode)
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("decode update manifest: %w", err)
	}
	return nil
}

func readUpdatePublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("invalid update public key PEM")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	publicKey, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("update key is not Ed25519")
	}
	return publicKey, nil
}

func verifyUpdateManifest(manifest *agentUpdateManifest, publicKey ed25519.PublicKey) error {
	signature, err := base64.StdEncoding.DecodeString(manifest.Signature)
	if err != nil {
		return fmt.Errorf("decode update signature: %w", err)
	}
	expectedPayload := manifest.Version + "\n" + manifest.URL + "\n" + manifest.SHA256
	if manifest.Payload != expectedPayload {
		return fmt.Errorf("update manifest payload mismatch")
	}
	if !ed25519.Verify(publicKey, []byte(manifest.Payload), signature) {
		return fmt.Errorf("update signature verification failed")
	}
	return nil
}

func downloadUpdateBinary(ctx context.Context, managementURL string, manifest *agentUpdateManifest) (string, error) {
	endpoint := managementEndpointURL(managementURL, manifest.URL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", err
	}
	if token := os.Getenv("THEMIS_MANAGEMENT_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client, err := managementHTTPClient(endpoint, 60*time.Second)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("update binary returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 100<<20))
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != strings.ToLower(manifest.SHA256) {
		return "", fmt.Errorf("update binary SHA-256 mismatch")
	}
	dir := filepath.Join(os.Getenv("ProgramData"), "Themis", "update")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "themis-agent.exe")
	if err := os.WriteFile(path, data, 0o700); err != nil {
		return "", err
	}
	return path, nil
}

func versionNewer(candidate, current string) bool {
	candidateParts := strings.Split(candidate, ".")
	currentParts := strings.Split(current, ".")
	for index := 0; index < len(candidateParts) || index < len(currentParts); index++ {
		candidateValue, currentValue := 0, 0
		if index < len(candidateParts) {
			candidateValue, _ = strconv.Atoi(candidateParts[index])
		}
		if index < len(currentParts) {
			currentValue, _ = strconv.Atoi(currentParts[index])
		}
		if candidateValue != currentValue {
			return candidateValue > currentValue
		}
	}
	return false
}

func launchUpdateHelper(staged string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	helper := filepath.Join(os.Getenv("ProgramData"), "Themis", "update", "apply-update.ps1")
	script := `$ErrorActionPreference = 'Stop'
$target = $env:THEMIS_UPDATE_TARGET
$staged = $env:THEMIS_UPDATE_STAGED
$root = Split-Path $target
$backup = Join-Path $root 'themis-agent.backup.exe'
$stop = Join-Path $root 'stop-agent.ps1'
$log = Join-Path $root 'logs\update.log'
New-Item -ItemType Directory -Path (Split-Path $log) -Force | Out-Null
"$(Get-Date -Format o) Stopping Themis agent before replacement" | Out-File $log -Append
if (-not (Test-Path $stop)) { throw 'Themis stop helper is missing; update aborted without replacing the binary.' }
& $stop -ConfigPath (Join-Path $root 'agent.json') -InstallRoot $root
Copy-Item $target $backup -Force
Copy-Item $staged $target -Force
"$(Get-Date -Format o) Replacement copied; starting Themis Agent task" | Out-File $log -Append
Start-ScheduledTask -TaskName 'Themis Agent'
$healthy = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Seconds 1
  try { $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8765/health' -TimeoutSec 2; if ($health.status -eq 'ok') { $healthy = $true; break } } catch {}
}
if (-not $healthy) {
  & $stop -ConfigPath (Join-Path $root 'agent.json') -InstallRoot $root
  Copy-Item $backup $target -Force
  Start-ScheduledTask -TaskName 'Themis Agent'
  "$(Get-Date -Format o) Update failed; backup restored" | Out-File $log -Append
  throw 'Themis update health check failed; restored backup.'
}
"$(Get-Date -Format o) Themis update healthy" | Out-File $log -Append
`
	if err := os.WriteFile(helper, []byte(script), 0o600); err != nil {
		return err
	}
	_ = os.Setenv("THEMIS_UPDATE_TARGET", executable)
	_ = os.Setenv("THEMIS_UPDATE_STAGED", staged)
	command := []string{"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", helper}
	process, err := os.StartProcess("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", command, &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		return err
	}
	return process.Release()
}
