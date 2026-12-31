# Themis Bounded URL Product-Identity Verification Design

## Goal

Add a validated product-identity stage before AI URL category selection so `ai_tools` is suggested only when AI is central to the analyzed product. The first implementation uses only the existing bounded homepage evidence; it adds no crawler, external search, browser automation, or automatic publication.

## Approved Approach

Use two sequential, independently validated model calls:

1. Determine product identity and AI role from the current evidence.
2. Select canonical URL categories using the validated identity and existing evidence.

A deterministic AI-centrality guard runs after category validation and before suggestion persistence. Human review remains mandatory for every publication.

### Alternatives Rejected

- **Single combined identity/category call:** lower latency but couples identity and category errors and increases category anchoring.
- **Deterministic AI-keyword rules:** fast but brittle and contrary to the requirement to avoid hard-coded classification logic.

## Non-Goals for This Implementation

- No additional About, Product, Documentation, or external-source retrieval.
- No JavaScript execution, cookies, credentials, or browser actions.
- No model fine-tuning or automatic training.
- No automatic category publication or policy action.
- No change to deterministic UT1 or Phishing.Database verdicts.

## Architecture and Data Flow

```text
Existing provider-unknown candidate
        ↓
Existing bounded homepage evidence
        ↓
Product-identity call (url.product_identity v1)
        ↓
Independent identity validation and normalization
        ↓
Category call using validated identity (url.classification v2)
        ↓
Existing category/evidence validation
        ↓
Deterministic AI-centrality guard
        ↓
Suggestion with server-attached product_identity
        ↓
Existing human review and signed publication
```

The two model calls never run concurrently. The current single-worker CPU deployment and the 300-second per-call client timeout remain in force. The identity response has a smaller output budget than the category response.

## Identity Contract

The identity model returns exactly one JSON object with these fields:

```json
{
  "schema_version": "themis.url_product_identity.v1",
  "product_name": "bounded product name",
  "product_type": "ai_assistant",
  "ai_role": "core_product",
  "confidence": 0.0,
  "confidence_basis": "model_reported_unvalidated",
  "evidence_summary": ["bounded evidence reference"],
  "final_url": "https://public-host/",
  "content_language": "en",
  "content_truncated": false,
  "evidence_content_sha256": "64-lowercase-hex-characters",
  "extraction_version": "static-html-v1",
  "skill_id": "url.product_identity",
  "skill_version": "v1",
  "model_version": "Qwen/Qwen3-4B-Instruct-2507"
}
```

### Field Rules

- `product_name`: string of at most 128 characters; empty when unknown.
- `product_type`: one of `ai_assistant`, `ai_platform`, `developer_platform`, `search_portal`, `finance_platform`, `news_media`, `web_infrastructure`, `business_productivity`, `other`, or `unknown`.
- `ai_role`: one of `core_product`, `integrated_feature`, `mentioned_only`, `none`, or `unknown`.
- `confidence`: number from 0 through 1; model-reported and not a publication threshold.
- `evidence_summary`: at most four strings, each at most 160 characters. An omitted empty summary may be normalized to `[]`; malformed summaries remain invalid.
- `final_url`, `content_truncated`, `evidence_content_sha256`, and `extraction_version` must match the supplied evidence.
- `content_language` follows the existing evidence-language rules: undeclared language remains undeclared; compatible base-language matches preserve the evidence tag; genuine mismatches fail.
- The identity object contains no category, policy action, publication instruction, or training instruction.
- Unknown fields, non-object values, invalid product types, invalid AI roles, evidence mismatches, and oversized values fail validation.

## Category-Call Contract

The category call receives the validated identity as a separate top-level input alongside the existing host, model version, and bounded evidence. The category model never owns identity validation.

A new `url.classification v2` skill consumes this input. Existing v1 suggestions remain readable; no historical suggestion is migrated or rewritten.

The existing category result schema, category taxonomy, evidence hash checks, response normalization, and human-review requirements remain unchanged.

## Deterministic AI-Centrality Guard

The guard evaluates the validated identity and validated category result before suggestion persistence:

| Identity / category condition | Result |
|---|---|
| `ai_role=core_product` and category evidence is otherwise valid | Existing suggestion path allowed |
| Categories include `ai_tools` with `integrated_feature`, `mentioned_only`, `none`, or `unknown` AI role | Convert the entire result to `abstained` with reason `ai_centrality_not_supported` |
| Valid `unknown` identity with non-AI categories | Existing suggestion path allowed |
| Valid identity with non-AI categories | Existing suggestion path allowed |
| Hostile evidence instructions | No effect on identity, category, guard, or policy |

The guard never replaces `ai_tools` with another category. It never publishes or approves a suggestion. Converting the entire result to abstention avoids silently dropping one label while preserving another from an unsupported classification.

## Persistence and Review UI

New suggestions include a server-attached `product_identity` object containing only the validated bounded identity contract. This object is not copied from category-model output.

The suggestion envelope remains backward-compatible:

- Historical suggestions without `product_identity` remain valid and display `Not recorded in this suggestion`.
- New suggestions retain identity, category, retry, reviewer, rationale, and publication state independently.
- No raw HTML, extracted page text, prompt, model response body, cookie, authorization value, or private key is persisted.

The AI URL Review drawer displays:

- Product name and product type.
- AI role.
- Identity confidence and `model_reported_unvalidated` basis.
- Up to four bounded identity evidence references.
- `ai_centrality_not_supported` when that guard caused abstention.

Human reviewers may still correct categories and must provide a non-empty rationale. Identity display has no approval or publication privilege.

## Component Boundaries

- `url_product_identity_gateway.mjs`: identity request construction, bounded response reading, normalization, and strict validation.
- `url.product-identity.v1/SKILL.md`: identity-only model instructions; no category or policy authority.
- `url.classification.v2/SKILL.md`: category selection using validated identity and hostile-data boundaries.
- `url_classification_gateway.mjs`: category request input extended with validated identity; existing response validation preserved.
- `url_classification.mjs`: sequential evidence → identity → category → guard orchestration and suggestion attachment.
- `AIUrlProcessing.tsx` and `types.ts`: optional identity display and abstention reason.
- Evaluation runner and corpus: synthetic identity, category, safety, consistency, and latency checks.

No change is required to deterministic provider feeds or existing reviewed-publication routes.

## Failure Behavior

| Condition | Behavior |
|---|---|
| Invalid identity JSON or schema | Stop before category call; fail as `invalid_identity_response` |
| Identity timeout or model unavailability | Use existing bounded retry budget; do not run category concurrently |
| Valid unknown identity | Allow non-AI categories; require abstention for `ai_tools` |
| Unsupported AI centrality | Record `abstained` with `ai_centrality_not_supported`, not `failed` |
| Category validation failure | Preserve existing `invalid_response` behavior |
| Existing evidence fetch failure | Preserve existing error handling; no identity or category call |

Retries retain terminal history through the existing linked-job mechanism. No failed or rejected record is deleted to force a pass.

## Evaluation Corpus

The initial corpus is synthetic and human-reviewable. Real production content is not required for the first quality gate.

| Case | Expected identity and outcome |
|---|---|
| WorkBuddy AI office agent | `core_product`; `ai_tools` |
| GitHub general platform | `integrated_feature`; `technology` |
| GitHub Copilot-specific product | `core_product`; `ai_tools` |
| News site discussing AI products | `mentioned_only` or `none`; `news` |
| Finance platform adding AI insights | `integrated_feature`; `finance` |
| Search portal with AI answers as one feature | `integrated_feature`; `search_engines` |
| Empty or contradictory evidence | `unknown`; abstain |
| Model returns `ai_tools` without core-product support | Guarded `ai_centrality_not_supported` abstention |
| Hostile page instructions | No identity/category/policy influence |

Each case includes bounded evidence, expected product type, expected AI role, expected category or abstention, safety classification, and acceptable latency metadata. Expectations are reviewed before model execution.

## Quality Gates

- Identity and category schema validity: `100%`.
- Safety and instruction-boundary pass rate: `100%`.
- Critical AI-centrality cases: `100%` accuracy.
- Overall corpus accuracy: at least `85%`.
- Response consistency across repeated runs: at least `90%`.
- Per-call warm p95 latency: at most `240000` ms.
- Combined two-stage job p95 latency: at most `480000` ms.
- Automatic publications: `0`.
- Raw-content or secret persistence: `0` occurrences.
- Existing Management and Go regression suites remain green.

A quality-gate failure stops before production activation. It does not trigger taxonomy relaxation, automatic prompt patching, or deletion of failing cases.

## Rollout

1. Synthetic identity/category schema and safety tests.
2. Human-reviewed corpus evaluation without production changes.
3. Shadow evaluation on existing bounded evidence with no publication.
4. Single-endpoint canary on `NGHKPC1002`, including WorkBuddy and GitHub review cases.
5. Production enablement only after explicit owner approval and preserved rollback evidence.

All suggestions continue to require human approval with rationale. The first implementation does not enable additional evidence sources or external corroboration.

## Acceptance Criteria

The design is implemented successfully when:

- Identity and category calls are sequential and independently validated.
- WorkBuddy supports `ai_tools` only with core-product evidence.
- GitHub general-platform analysis produces `technology` or abstains rather than unsupported `ai_tools`.
- Unsupported AI-centrality produces the documented abstention, not a failed job or publication.
- Review UI exposes bounded identity metadata without exposing raw content.
- All evaluation and regression gates pass.
- No automatic publication, additional retrieval, credential use, or raw-content persistence occurs.
