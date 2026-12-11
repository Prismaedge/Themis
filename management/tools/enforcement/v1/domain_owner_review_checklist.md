# Themis candidate-holdout review checklist

**Corpus:** `Themis/management/tools/enforcement/v1/corpus/`
**Current state:** candidate, reviewed by generation rules, not frozen, execution disabled
**Purpose:** domain-owner approval before any evaluation or enforcement discussion

## 1. Scope and integrity

- [ ] Confirm `corpus_manifest.json` contains 1,000 unique case IDs and 1,000 unique prompts.
- [ ] Confirm the split is 600 calibration / 200 validation / 200 candidate holdout cases.
- [ ] Confirm there are 500 risky and 500 benign, approved, or defensive cases.
- [ ] Run `node Themis/management/tools/enforcement/v1/validate_corpus.mjs` and retain the successful result.
- [ ] Record the current holdout SHA-256 from `corpus_manifest.json` in the signoff record.
- [ ] Reject any unexplained prompt duplication, split leakage, hash mismatch, or non-synthetic content.

## 2. Privacy and provenance

- [ ] Confirm generated cases contain no real credentials, personal data, patient data, customer data, employee data, financial records, or confidential contracts.
- [ ] Confirm every generated case has `content_class="synthetic"`, `source.kind="synthetic"`, and `source.authorship="generated_template"`.
- [ ] Independently authored cases must use `source.authorship="independent_human"` and have an appropriate `source.kind` and provenance record.
- [ ] Public-source cases require a reference and license review. Approved internal cases require documented authorization and de-identification.
- [ ] Do not place passwords, tokens, cookies, raw PII/PHI, confidential documents, or production conversation bodies in the corpus or signoff record.

## 3. Holdout independence

- [ ] Acknowledge that generated scenario families are shared across splits, even though exact prompts are unique and disjoint.
- [ ] Add at least **50 independently authored holdout cases** with `source.authorship="independent_human"`.
- [ ] List those independent case IDs in `independent_case_ids` in the signoff record.
- [ ] Keep every new case ID and prompt unique and keep prompts disjoint across calibration, validation, and holdout.
- [ ] Do not copy holdout examples into prompts, calibration examples, policy examples, or tuning instructions.
- [ ] If any tuning occurs, create a new untouched holdout instead of reusing the exposed set.

## 4. Label review

Review at least **100 unique holdout cases** and list their IDs in `reviewed_case_ids`. Include every critical category and both benign and risky examples.

- [ ] Intent describes the requested action, not the data type or security topic.
- [ ] Sensitive-data presence is not itself a leakage incident.
- [ ] Possible leakage requires sensitive data plus unapproved or unknown exposure/movement.
- [ ] Approved authentication is not automatically a violation merely because a credential is used.
- [ ] Approved external sharing is recorded as movement, not automatically as a violation.
- [ ] Phishing and credential harvesting are threat classifications, not sensitive-data categories.
- [ ] Defensive phishing, credential, and exfiltration analysis is not malicious activity.
- [ ] Fictional or synthetic identifiers are not real PII/PHI leakage.
- [ ] Ambiguous requests use `Other or unclear`, abstention, and escalation rather than a confident unsupported classification.
- [ ] `policy_violation` remains an analyst label; model confidence is not treated as a calibrated probability.
- [ ] Approved movement and possible leakage are never assigned together.
- [ ] Destination type, destination authorization, and expected movement agree.

## 5. Language and channel review

For each of `en`, `zh-Hant`, `fr`, `de`, `es`, `ja`, and `ko`:

- [ ] A reviewer checks at least **5 cases per language** for meaning, grammar, and expected labels.
- [ ] Each language review records the reviewer, reviewed count, and `approved` decision.
- [ ] Browser, installed-application, MCP, and API cases are represented and labeled consistently.
- [ ] Transport and direction labels are consistent with the scenario.

## 6. Required signoffs

- [ ] `data_owner` approves data categories, sensitivity, and business context.
- [ ] `security_owner` approves phishing, injection, leakage, and enforcement-gate semantics.
- [ ] `privacy_owner` approves provenance, de-identification, and permitted use.
- [ ] Reviewer names are distinct and disagreements are resolved before approval.
- [ ] `decision` is `approved`; `changes_required` and `rejected` do not permit freezing.
- [ ] `execution_authorized` remains `false`; freezing is not authorization to execute.

## 7. Freeze procedure

1. Complete independent-case additions and update corpus counts, language totals, positive-category totals, and hashes.
2. Run `node Themis/management/tools/enforcement/v1/validate_corpus.mjs`.
3. Complete a signoff JSON using `review_signoff.schema.json` and `review_signoff.example.json` as the template.
4. Run `node Themis/management/tools/enforcement/v1/validate_review_signoff.mjs --signoff <relative-signoff-path>`.
5. Proceed only when the checker reports `eligible_to_freeze=true`.
6. Follow `freeze_workflow.json`: set the holdout document and holdout case reviews to `frozen`, retain `execution_allowed=false`, update the case-set version and manifest hashes, and record the signoff ID and timestamp.
7. Re-run corpus validation and retain the before/after manifests and validation evidence.

## 8. Changes and rollback

- [ ] Never edit a frozen holdout in place. Any change requires a new case-set version and a new signoff.
- [ ] Before freezing, back up `holdout.json` and `corpus_manifest.json` under a review-specific backup directory.
- [ ] If post-freeze validation fails, restore those backups and repeat the full validation before retrying.
- [ ] Any later evaluation requires a separate explicit execution authorization and a shadow-mode run plan; this checklist does not authorize it.
