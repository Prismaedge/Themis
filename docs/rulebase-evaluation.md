# Pipelock rulebase, AI Guardrail, and Presidio evaluation

## Rulebase assessment

Pipelock's rule architecture is a strong deterministic enforcement layer for Themis:

- Versioned YAML bundles declare rule type, stability, severity, confidence, references, tags, and patterns.
- Detached Ed25519 signatures establish bundle authenticity.
- Trust policy distinguishes embedded official keys, operator-trusted third-party keys, and explicitly unsigned bundles.
- Lock state can pin signer fingerprints and SHA-256 digests; freshness, version, signer-rotation, and rollback controls protect updates.
- Signed standard-tier rules can replace compiled standard defaults. Community rules are additive. Load errors are surfaced rather than silently weakening the active configuration.
- DLP, injection, and tool-poison rules map naturally to Themis findings without exposing matched source text.

Themis passes `--rules` into this loader and converts signed tool-poison rules into the MCP tool scanner configuration. Invalid bundle loading fails agent startup.

## Recommended detection composition

| Detection need | Primary layer | Reason | Default enforcement |
| --- | --- | --- | --- |
| Known API keys, tokens, connection strings | Pipelock DLP/rules | Deterministic, low latency, high confidence | Block |
| Known prompt-injection phrases and exfiltration instructions | Pipelock injection rules | Fast local pre-filter with explainable rule IDs | Block |
| MCP tool-description poisoning | Pipelock MCP scanner + signed rules | Protocol-aware inspection of tool metadata | Block |
| Contextual or novel unsafe prompts | AI Guardrail | Semantic/model-based evaluation beyond signatures | Guardrail verdict |
| PII/PHI entities | Microsoft Presidio | Entity recognition, scores, and text offsets | Redact locally |
| Unknown provider/endpoint usage | Themis attribution | Destination/process evidence for Shadow AI | Observe |

The layers are complementary. Signatures should not be replaced by a model, and a model should not be treated as a deterministic secret detector or a source of reliable character offsets.

## Current execution order

1. Validate the mediated flow and establish attribution/session state.
2. Scan the destination URL.
3. Apply protocol-aware Pipelock DLP, injection, or MCP inspection.
4. If not already blocked, invoke configured external analyzers with bounded timeouts.
5. Apply Presidio redaction offsets locally and compose the final verdict.
6. Deduplicate findings and export privacy-safe evidence.

A block finding from any layer produces a block verdict. Redaction changes produce a redact verdict when no block is present. External analyzer outages produce a warning while fail-open, or a block with `--fail-closed`.

## Presidio integration

The adapter calls Presidio Analyzer's `POST /analyze` with `text` and `language`. It accepts `entity_type`, `start`, `end`, and `score`; Themis creates a PII finding and applies the returned offsets locally. This avoids depending on a second remote anonymizer response and keeps the final redaction policy inside Themis.

Operational requirements:

- Prefer an endpoint-local or trusted private Presidio deployment; analysis necessarily exposes submitted text to that analyzer.
- Validate language/recognizer coverage for the deployment's data classes and locales.
- Test offset handling for Unicode and overlapping entities. Themis applies offsets to UTF-8 text and rejects invalid redaction ranges rather than exporting a partially redacted result as safe.
- Keep redacted-content export disabled unless an explicit audit workflow requires it.

## AI Guardrail integration

The generic adapter posts text, transport, direction, session ID, and attribution to a configured evaluation endpoint. It accepts an `action` and structured `findings`. Production integration should version this contract, require authentication/TLS, bound response size and latency, and preserve analyzer identity in findings.

## Gaps and next work

- Management policy edits are not yet compiled into signed Pipelock bundles or distributed to endpoints.
- Policy enable/action controls do not yet dynamically reprogram the running `Engine`; they currently represent management-plane configuration.
- Add a policy compiler that maps approved console changes into a signed, versioned bundle with explicit signer and rollout state.
- Add per-layer action policy without losing Pipelock's integrity/freshness guarantees.
- Add proxy-to-Engine forwarding so every mediated proxy verdict uses the same attribution, Guardrail, Presidio, and evidence pipeline.
- Add production Presidio and Guardrail conformance tests against real deployments, including timeout, malformed response, Unicode, overlap, and availability scenarios.
- Measure false positives/negatives on an approved evaluation corpus before choosing fleet-wide block policies.
