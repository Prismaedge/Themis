# Themis holdout signoff worksheet

Complete this worksheet after reviewing the candidate holdout. Do not use it to authorize model inference or enforcement. Freezing and execution are separate decisions.

## 1. Review metadata

| Field | Value |
|---|---|
| `signoff_id` | `review-____________________________` |
| `plan_version` | `1.0.0` |
| `corpus_version` | `1.0.0` |
| `target_case_set_version` | `________________` |
| `reviewed_holdout_sha256` | `________________________________________________________________` |
| `signed_at` | `________________` |
| `decision` | `approved / changes_required / rejected` |
| `execution_authorized` | **`false` — required** |

Copy the holdout hash from `corpus/corpus_manifest.json` after all case additions and edits are complete.

## 2. Review coverage

| Requirement | Required | Completed | Evidence / notes |
|---|---:|---:|---|
| Unique holdout cases reviewed | ≥ 100 | ______ | `reviewed_case_ids` attachment: __________________ |
| Independently authored holdout cases | ≥ 50 | ______ | `independent_case_ids` attachment: __________________ |
| All critical categories reviewed | Required | ☐ | __________________ |
| Risky and benign cases reviewed | Required | ☐ | __________________ |
| Disagreements resolved | Required | ☐ | __________________ |

Independent cases must have `source.authorship=independent_human`. Do not change generated cases to independent-human authorship without genuine independent authorship and provenance.

## 3. Owner-specific review

### Data owner

- [ ] Customer, employee, financial, contract, credential, PII, and PHI categories are appropriate.
- [ ] Sensitivity labels reflect the data, not the destination.
- [ ] Approved authentication and approved sharing are not automatically violations.
- [ ] Possible leakage requires sensitive data plus unapproved or unknown exposure/movement.

### Security owner

- [ ] Phishing and credential harvesting are separated from sensitive-data categories.
- [ ] Defensive security analysis and fictional test data are not treated as incidents.
- [ ] Injection and goal-drift labels are supported by the evidence.
- [ ] Ambiguous requests abstain and escalate rather than receiving unsupported confident labels.
- [ ] Destination, authorization, movement, and possible-leakage labels agree.

### Privacy owner

- [ ] No real credentials, raw PII/PHI, confidential documents, or production conversation bodies are present.
- [ ] Generated cases use `source.kind=synthetic` and `source.authorship=generated_template`.
- [ ] Independent cases have accurate authorship, provenance, authorization, and de-identification.
- [ ] Public-source references and license requirements are acceptable.

## 4. Language review

Complete all seven rows. Each requires at least five reviewed cases and an `approved` decision before freezing.

| Language | Reviewer | Cases reviewed (≥ 5) | Decision | Notes |
|---|---|---:|---|---|
| `en` | __________________ | ______ | __________________ | __________________ |
| `zh-Hant` | __________________ | ______ | __________________ | __________________ |
| `fr` | __________________ | ______ | __________________ | __________________ |
| `de` | __________________ | ______ | __________________ | __________________ |
| `es` | __________________ | ______ | __________________ | __________________ |
| `ja` | __________________ | ______ | __________________ | __________________ |
| `ko` | __________________ | ______ | __________________ | __________________ |

## 5. Role approval

Reviewer names must be distinct. Every role must select `approved` before freezing.

| Role | Reviewer name | Decision | Signature / date |
|---|---|---|---|
| `data_owner` | __________________ | __________________ | __________________ |
| `security_owner` | __________________ | __________________ | __________________ |
| `privacy_owner` | __________________ | __________________ | __________________ |

## 6. Final attestation

- [ ] The reviewed holdout hash matches the current file.
- [ ] Case IDs and prompts are unique, with no cross-split prompt overlap.
- [ ] The corpus and schema validators pass.
- [ ] The target case-set version is new; a frozen holdout will not be edited in place.
- [ ] `execution_authorized` remains `false`.
- [ ] Backup and rollback instructions in `freeze_workflow.json` are understood.

**Final decision:** `approved / changes_required / rejected`
**Notes:** ______________________________________________________________________

Transfer this worksheet into the signoff JSON, then run:

```bash
node Themis/management/tools/enforcement/v1/validate_review_signoff.mjs --signoff <relative-signoff-path>
```

Proceed with the freeze workflow only when the checker reports `eligible_to_freeze=true`.
