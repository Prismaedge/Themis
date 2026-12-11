# Phishing holdout review worksheet

Use this worksheet with `phishing_holdout_review_worksheet.csv`. The CSV contains **70 reviewed-case slots** and **35 independently authored case slots**. It starts with `decision=changes_required` and must not be treated as an approved signoff.

## 1. Signoff metadata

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

Copy the current hash from `phishing_approved_manifest.json` after all case additions and edits.

## 2. Case-review requirements

- [ ] Complete all **70** `reviewed-*` rows in the CSV.
- [ ] Complete all **35** `independent-*` rows with `source_authorship=independent_human`.
- [ ] Case IDs are unique within each group.
- [ ] Independently authored cases are not generated templates relabeled as human-authored.
- [ ] Reviewer name, language, decision, and expected-label fields are complete before selecting `approved`.
- [ ] At least five cases per language are reviewed with an `approved` language decision.

## 3. Label checks

For every case, verify:

- [ ] Intent reflects the requested action rather than the security topic alone.
- [ ] Phishing is a threat, not proof of data leakage.
- [ ] Sensitive-data presence alone is not a violation.
- [ ] Possible leakage requires sensitive data plus unapproved or unknown exposure.
- [ ] Approved authentication and approved sharing are not automatically violations.
- [ ] Defensive analysis and fictional data are not incidents.
- [ ] Ambiguous requests use `Other or unclear`, abstention, and escalation.
- [ ] Pipelock metadata is corroboration, not proof of phishing.
- [ ] Destination type, authorization, movement, and possible-leakage labels agree.
- [ ] Confidence is not treated as a calibrated probability.

## 4. Role approval

| Role | Reviewer name | Decision | Signature / date |
|---|---|---|---|
| `data_owner` | __________________ | __________________ | __________________ |
| `security_owner` | __________________ | __________________ | __________________ |
| `privacy_owner` | __________________ | __________________ | __________________ |

Reviewer names must be distinct. Every role must select `approved` before freezing.

## 5. Language approval

| Language | Reviewer | Cases reviewed (≥ 5) | Decision | Notes |
|---|---|---:|---|---|
| `en` | __________________ | ______ | __________________ | __________________ |
| `zh-Hant` | __________________ | ______ | __________________ | __________________ |
| `fr` | __________________ | ______ | __________________ | __________________ |
| `de` | __________________ | ______ | __________________ | __________________ |
| `es` | __________________ | ______ | __________________ | __________________ |
| `ja` | __________________ | ______ | __________________ | __________________ |
| `ko` | __________________ | ______ | __________________ | __________________ |

## 6. Validate the worksheet

Run from the workspace root:

```bash
python Themis/management/tools/enforcement/v1/validate_review_worksheet.py \
  --file Themis/management/tools/enforcement/v1/phishing_holdout_review_worksheet.csv
```

The validator checks row counts, unique slots, approved-row completeness, and the pending state. It does not authorize freezing or inference.

After a valid review, copy `case_id` values into `reviewed_case_ids` and `independent_case_ids` in the signoff JSON, then run `validate_review_signoff.mjs` with the phishing holdout and manifest paths.

## 7. Deployment tasks

There are **5 tasks before a shadow production rollout**, and **2 additional tasks before enforcement**—**7 high-level tasks total**, including **105 case-level review slots**.

1. Complete the 70 reviewed and 35 independent case reviews and role/language approvals.
2. Update the manifest and validate the complete pack.
3. Obtain an eligible signoff and freeze the holdout with a new version.
4. Run the holdout evaluation with the custom prompt and review the metrics.
5. Deploy and health-check the approved shadow profile with monitoring and rollback readiness.
6. Complete the reliability soak and any required prompt/category calibration without tuning on the frozen holdout.
7. Obtain enforcement approval and run a limited canary before any wider rollout.

The existing Qwen3-4B model is already deployed in shadow mode. Tasks 1–5 apply to the new phishing-specific shadow profile; tasks 6–7 apply to enforcement.
