from __future__ import annotations

import json
from pathlib import Path

PATH = Path(__file__).resolve().parent / "bug-ledger.json"
data = json.loads(PATH.read_text(encoding="utf-8"))
by_id = {bug["bug_id"]: bug for bug in data["bugs"]}
INSTALLER = "Installer/Windows lifecycle verification is a separate subsystem program."
MANAGEMENT = "Browser/Management verification is a separate subsystem program."
BROWSER = "Browser Sensor state-machine verification is a separate subsystem program."
URL = "URL verdict/cache/feed verification is a separate subsystem program."


def entry(number, subsystem, files, symptom, cause, reason, *, fix="", merges=(), seeds=()):
    bug = by_id[f"BUG-{number:04d}"]
    if bug.get("status") not in {"discovered", "deferred"}:
        return
    if fix:
        bug["fix_commits"] = [fix]
    bug.update({
        "subsystem": subsystem,
        "source_files": files,
        "symptom": symptom,
        "root_cause": cause,
        "invariant_ids": [],
        "seed_tests": list(seeds),
        "status": "deferred" if reason else "discovered",
        "deferred_reason": reason,
        "counterexample_artifacts": [],
        "merge_commits": list(merges),
    })


entry(1, "installer", ["installer/atlas.iss"],
      "Endpoint setup could run before its management credential was available.",
      "The Inno Setup Run step executed configuration before the token was written in ssPostInstall.", INSTALLER)
entry(2, "installer", ["installer/atlas.iss", "scripts/install-windows.ps1"],
      "Packaged installation could resolve agent and rules from the wrong directory.",
      "Payload paths depended on implicit script-relative defaults instead of explicit package paths with validated fallbacks.", INSTALLER)
entry(3, "other", ["agent/cmd/atlas/heartbeat.go", "management/server/index.mjs", "rules/published/healthcare-phi-pii/bundle.lock", "rules/published/pipelock-community/bundle.lock"],
      "Endpoint inventory missed live agents and signed rule packages lacked lock metadata.",
      "No periodic heartbeat registration path existed and published rule packages omitted bundle.lock files.",
      "Endpoint lifecycle and rule packaging verification require a separate design.")
entry(4, "other", ["deploy/firewall-entrypoint.sh", "deploy/firewall.Dockerfile"],
      "Firewall failed to write rule freshness state in a read-only container.",
      "Pipelock writes beside active rules while the image rule source and root filesystem are immutable.",
      "Deployment/filesystem verification is outside the pure Go pilot.")
entry(5, "other", ["agent/atlas/mediation.go", "agent/internal/scanner/response.go", "agent/internal/scanner/scanner.go"],
      "Large HTML responses caused slow browser mediation.",
      "Generic response scanning duplicated Browser Shield work and deep analysis was not restricted by size or mutating HTTP method.",
      "Pipelock scanner and performance verification require a separate design.")
entry(6, "other", ["agent/atlas/adapters.go", "agent/atlas/async_sink.go", "agent/atlas/mediation.go", "management/server/behavior.mjs", "management/server/sessions.mjs"],
      "AI traffic evidence, provider observation, and Behavior investigation were incomplete or inconsistent.",
      "The evidence path lacked bounded asynchronous delivery and provider-aware mediation/session projections; the hardening change spans multiple subsystems.", "")
entry(7, "management", ["management/server/index.mjs", "management/tools/build_browser_sensor_package.mjs", "scripts/build-windows-installer.ps1"],
      "Endpoint package 0.1.21 publishing produced stale or missing versioned assets.",
      "Build and publish flow hardcoded prior versions and did not build/copy the browser package or propagate versions through metadata and installer output.",
      "Management package and update verification require a separate design.")
entry(8, "management", ["management/server/index.mjs", "management/server/browser_sensor_routes.test.mjs"],
      "Nested agent downloads failed and path handling risked escaping the download root.",
      "The route reduced URLs to basename, discarding nested paths, and lacked explicit resolved-path containment.", MANAGEMENT)
entry(9, "installer", ["browser-extension/scripts/Install-ThemisManagedBrowser.ps1", "installer/tests/browser-package-download.test.ps1"],
      "Managed browser policy used the wrong registry value and CRX integrity was not verified.",
      "Installer read and wrote value 1 instead of ThemisBrowserSensor and parsed the CRX before downloading and validating its SHA-256.", INSTALLER)
entry(10, "installer", ["browser-extension/scripts/Register-ThemisNativeHost.ps1", "installer/themis.iss", "scripts/build-windows-installer.ps1"],
      "Native host replacement failed while running and signing mode was inconsistent.",
      "The installer copied over an active native-host binary without process/path matching and did not propagate signed-build requirements consistently.", INSTALLER)
entry(11, "browser", ["browser-extension/scripts/Test-ThemisBrowserSensor.ps1", "browser-extension/scripts/prepare-fixture.mjs"],
      "Browser fixture omitted runtime assets and cleanup left descendant processes.",
      "Fixture packaging copied dist without assets and cleanup stopped only root processes rather than process trees.", BROWSER)
entry(12, "sic", ["agent/cmd/themis/browser_server.go", "agent/cmd/themis/semantic_spool.go", "agent/cmd/themis/semantic_turn_test.go"],
      "Semantic SIC submissions carried a policy identifier instead of a SHA-256 digest.",
      "The snapshot policy string was forwarded without hashing and non-2xx uploader results lacked explicit rejection logging.",
      "SIC/signing verification is a separate subsystem program.", seeds=["TestNativeSemanticTurnRedactsBeforeEncryptedSubmission"])
entry(13, "management", ["management/server/browser_correlation.mjs", "management/server/correlation_history_recovery.test.mjs", "management/server/sessions.mjs"],
      "Gemini Ask/resubmission history produced ambiguous or duplicate browser sessions after restart.",
      "Correlation lacked deterministic primary/superseded selection, override-receipt exclusion, and deterministic history rebuild during recovery.", MANAGEMENT)
entry(15, "management", ["management/server/browser_correlation.mjs", "management/server/browser_correlation.test.mjs"],
      "Network events predating browser capture could be correlated as provider submissions.",
      "Compatibility used only a symmetric time window and lacked capture-before-network chronology with bounded clock skew.", MANAGEMENT,
      seeds=["network events before browser capture are history rather than provider submission"])
entry(17, "management", ["management/server/sessions.mjs", "management/server/sessions.test.mjs"],
      "Gemini IP-only gateway telemetry appeared as catch-all conversation sessions.",
      "Session projection treated endpoint-bucket identifiers as conversation IDs and allowed them to capture observations.", MANAGEMENT,
      seeds=["Gemini gateway catch-all telemetry stays in audit events without a Sessions row"])
entry(19, "browser", ["browser-extension/src/provider-adapters.js", "browser-extension/test/paste-gate.test.mjs"],
      "Provider Paste handlers could insert content before the Themis hold decision.",
      "Paste listener registration and removal used bubble phase, allowing target handlers to run first.", BROWSER)
entry(21, "url_verdict", ["agent/themis/urlfeed/sources.go", "agent/themis/urlfeed/control.go", "agent/cmd/themis-url-verdict/main.go"],
      "URL snapshot imports were brittle with malformed records and lacked verified offline import.",
      "One malformed UT1 record aborted an update; text snapshots lacked reusable verified-reader import, bounded invalid-entry handling, and digest/size checks.", URL,
      fix="8fdc1ee4c039c48d96b9b9fd51ad6521bcf96593", merges=["4da48e7f9f96b8b3429ecf5ac22878536ede0d56"])
entry(22, "url_verdict", ["agent/themis/urlfeed/sources.go", "agent/cmd/themis-url-verdict/main_test.go"],
      "Malformed text-feed records could abort otherwise valid phishing source updates.",
      "Text feed domain and URL lines were inserted without normalization checks or the shared bounded invalid-entry policy.", URL,
      fix="3337bb2e6105c21a161bca397230b4f6ac7510e4", merges=["ce5da7bb8a5d248591fe26396db10ca834a125ef"])
entry(23, "management", ["deploy/management.Dockerfile", "management/server/browser_sensor_package.test.mjs"],
      "Management container omitted navigation gate HTML and CSS resources.",
      "The Docker image copied extension JavaScript and assets but not the static navigation gate documents required by browser mediation.",
      "Management package and browser-resource verification require a separate design.",
      fix="c549079a96262fddf4c8356ec869dd3c47a743ad", merges=["7f49e2a76599fcf710641412bf7943e478355ed2"])
entry(24, "other", ["docs/superpowers/plans/2026-12-23-browser-sensor-navigation-continuation.md", "docs/superpowers/specs/2026-12-23-ai-url-classification-design.md"],
      "Design history references navigation and URL classification defects without changing runtime code.",
      "Documentation-only commit captures remediation designs; executable fixes are tracked separately.",
      "Design-only history reference; executable navigation fixes are BUG-0025 through BUG-0027.")
entry(25, "browser", ["browser-extension/src/navigation-state.js", "browser-extension/test/navigation-state.test.mjs"],
      "Navigation authorizations could outlive their window and operations could race across instances.",
      "Authorization expiry was not capped and the serialization queue was instance-local, allowing unbounded lifetime and cross-instance races.", BROWSER)
entry(26, "browser", ["browser-extension/src/navigation.js", "browser-extension/src/service-worker.js"],
      "Navigation continuation lost pending state and could mishandle invalid native decisions.",
      "Continuation state lived only in memory; pruning was synchronous, native responses were not action-validated, and override authorization was not awaited.", BROWSER)
entry(27, "browser", ["browser-extension/src/navigation.js", "browser-extension/test/navigation.test.mjs", "browser-extension/test/session-dnr-fixture.mjs"],
      "Worker restart left navigation session rules and in-memory exception state inconsistent.",
      "Session DNR rules were not reconciled against owned exception records, ID allocation ignored persisted rules, and release could race configuration.", BROWSER,
      merges=["d42e27eae0a6b604d9198cd3f26ed485603e04a1"])
entry(29, "management", ["management/src/urlCategoryCatalog.ts"],
      "Serial Node TypeScript tests failed while loading the shared URL category catalog.",
      "The JSON module import lacked the required import attribute under Node's type-stripping test path.", MANAGEMENT)
entry(30, "management", ["management/src/App.tsx", "management/tests/event-availability-ui.test.mjs"],
      "Endpoint event drawer displayed generic missing-data labels instead of evidence-specific availability.",
      "The component duplicated fallback formatting instead of using the shared resolver and endpoint inventory provenance.", MANAGEMENT,
      merges=["2d746d86f825d78371528ff9f58f995a6ec048b1"], seeds=["endpoint evidence drawer uses the shared availability resolver and endpoint inventory"])
entry(32, "semantic", ["agent/themis/semantic.go", "agent/themis/semantic_phishing_prompt.md", "agent/themis/semantic_remediation_prompt_test.go"],
      "Semantic intent and risk review remained systematically misclassified after the v3 evaluation.",
      "Prompt precedence under-specified instruction-review intent, retrieval, movement, sensitivity, abstention, and defensive phishing semantics.",
      "Prompt/model semantic quality requires separately authorized live evaluation; static prompt markers are E0 evidence only.",
      seeds=["TestSemanticPromptV230RemediationContract"])


def duplicate(number, canonical, merge_hash):
    bug = by_id[f"BUG-{number:04d}"]
    target = f"BUG-{canonical:04d}"
    bug.update({
        "duplicate_of": target,
        "status": "deferred",
        "root_cause": f"Merge reference duplicates the originating fix recorded in {target}.",
        "deferred_reason": f"Duplicate merge reference; canonical bug is {target}.",
        "source_files": [],
        "invariant_ids": [],
        "counterexample_artifacts": [],
    })
    target_bug = by_id[target]
    target_bug["merge_commits"] = sorted(set(target_bug.get("merge_commits", []) + [merge_hash]))


duplicate(14, 13, "7111fccd3876044e7905a78505750d51d44b69af")
duplicate(16, 15, "4b572014f52d2e80da11cf7b38a2c16ac8084e1e")
duplicate(18, 17, "8422b6a08dc5f9957722689676825dbfd1bb51a1")
duplicate(20, 19, "e46c890b6fcbee566ad835f29a87f943943f54ea")
duplicate(28, 27, "d42e27eae0a6b604d9198cd3f26ed485603e04a1")
duplicate(31, 30, "2d746d86f825d78371528ff9f58f995a6ec048b1")

assert len(data["bugs"]) == 32
assert all(bug["root_cause"] for bug in data["bugs"])
assert all(bug["status"] in {"discovered", "deferred", "specified", "implemented", "verified", "counterexample"} for bug in data["bugs"])
assert all(bug["duplicate_of"] in by_id for bug in data["bugs"] if bug["duplicate_of"])
PATH.write_bytes((json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
print("curated 32 entries with canonical fixes, merge references, and follow-up scopes")
