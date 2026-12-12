# Numbat endpoint integration and safe agent replacement design

Date: 2026-12-05

## Scope

Integrate a version-pinned Numbat sidecar into the Windows 11 Themis endpoint agent for supported installed-agent telemetry. Numbat remains monitor-only. Existing Gemini/Copilot browser mediation stays in the Themis gateway and is not represented as Numbat coverage.

Numbat upstream commit `ddca6969e42d0dd3e1e30238ab01d5c66ac1d145` and record schema 0.5.0 are the initial compatibility baseline. Its Apache 2.0 license and required notices must accompany the bundled binary.

Numbat does not implement an entropy detector. Themis performs entropy and DLP analysis locally and exports only bounded classifications, detector metadata, entropy bands, and redacted evidence. Raw mapped content never leaves the endpoint through this integration.

## Architecture

1. The signed Windows package contains `themis-agent.exe`, a pinned `numbat.exe`, checksums, licenses, and endpoint scripts.
2. The installer enables Numbat monitor-only hooks for Gemini CLI, Copilot CLI/VS Code, and Kimi Code when those supported hosts are present. It preserves unrelated host configuration.
3. Numbat writes a protected, size-bounded local NDJSON spool. The spool is accessible only to SYSTEM and Administrators and is not an evidence-export path.
4. Themis validates record size, schema version, event identity, and supported source agent before normalization. Invalid or oversized records produce diagnostics without affecting gateway inspection.
5. Themis deduplicates by Numbat event/finding identity and normalizes provider, session, tool, file-event, and finding metadata.
6. For supported retained content, Themis calculates entropy locally and emits only an entropy band and detector metadata. Numbat-originated findings remain distinguishable from Pipelock, Presidio, and Guardrail findings.
7. Numbat sensor availability, version, event count, finding count, DLP-match count, and entropy-band counts are exposed without renaming existing Pipelock metrics.
8. Sidecar failure is fail-open for endpoint availability and visible as a sensor-health warning. It never disables network mediation or silently claims Numbat coverage.

## Privacy and limits

- No browser-upload coverage is claimed for Numbat.
- No Numbat enforcement hooks are installed.
- No hidden model reasoning is collected.
- Raw Numbat mapped content is confined to the protected endpoint spool and is never delivered to Management.
- Management stores only normalized metadata, entropy bands, findings, and redacted evidence.
- Spool reads, parsing, and event batches have explicit byte and record limits.
- Existing Themis and Numbat configurations are preserved; uninstall removes only integration-owned entries.

## Safe replacement

A shared Windows stop helper performs the following sequence:

1. Stop the `Themis Agent` scheduled task so it cannot restart the process during replacement.
2. Resolve expected executable paths from the protected Themis configuration and known installation roots.
3. Stop only running processes whose resolved executable path exactly matches an expected Themis agent path.
4. Wait for process exit and verify that the binary can be replaced. A same-named process at another path is not touched.
5. Return success when no prior Themis process exists, supporting first installation.

The stop helper runs before Inno Setup file replacement, before direct PowerShell binary copying, and before automatic-update replacement. The updater then starts the scheduled task, checks local health, and restores its binary backup if health verification fails.

## Verification

- Numbat schema validation, supported-agent mapping, malformed records, size limits, and deduplication.
- Entropy bands and privacy checks proving raw mapped content is absent from exported evidence.
- Sidecar unavailable and partial-spool recovery behavior.
- Stop helper first-install behavior, exact-path process selection, scheduled-task stop, and restart.
- Installer/update stop-before-copy ordering and automatic-update health rollback.
- Existing Themis, attachment, proxy, Management, installer, and signing regressions.
- Signed Windows installer reinstall with an already-running endpoint, followed by tray/version/health verification.

## Delivery

Produce a new signed Windows 11 installer and matching signed agent manifest. Do not enable blocking enforcement. Do not alter the existing gateway inspection scope or unrelated Management services.
