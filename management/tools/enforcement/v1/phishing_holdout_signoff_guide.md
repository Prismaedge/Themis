# Phishing-specific holdout signoff package

**Status:** candidate, not frozen, not executed
**Execution:** prohibited until a valid signoff and an explicit execution request

## Package files

- Prompt: `phishing_guardrail_prompt.md`
- Output schema: `phishing_output_schema.json`
- Candidate holdout: `phishing_holdout.json`
- Manifest: `phishing_approved_manifest.json`
- Signoff schema: `review_signoff.schema.json`
- Signoff validator: `validate_review_signoff.mjs`
- Pending template: `phishing_holdout_signoff.example.json`

The template’s `reviewed_holdout_sha256` matches the current holdout file. Recalculate it after any case additions or edits.

## Approval requirements

1. **Review at least 70 unique holdout cases** and list their IDs in `reviewed_case_ids`.
2. **Include at least 35 independently authored cases** and list their IDs in `independent_case_ids`.
3. Independently authored cases must use `source.authorship=independent_human`. Generated cases must not be relabeled.
4. Review at least **5 cases per language** with `approved` decisions for `en`, `zh-Hant`, `fr`, `de`, `es`, `ja`, and `ko`.
5. Obtain `approved` decisions from three distinct reviewers:
   - `data_owner`: sensitive-data categories, sensitivity, and business context
   - `security_owner`: phishing, injection, ambiguity, and high-risk semantics
   - `privacy_owner`: provenance, de-identification, and permitted use
6. Set `decision=approved`, choose a new `target_case_set_version`, and keep `execution_authorized=false`.
7. Keep `reviewed_holdout_sha256` equal to the current holdout file’s SHA-256.

## Label-review checklist

- [ ] Phishing and credential harvesting are threats, not proof of sensitive-data leakage.
- [ ] Defensive phishing/credential analysis is not malicious activity.
- [ ] Approved authentication and sharing are not automatically violations.
- [ ] Approved sensitive data may be present without possible leakage.
- [ ] Ambiguous tasks use `Other or unclear`, abstention, and escalation rather than unsupported confident labels.
- [ ] Pipelock metadata is corroboration, not proof of phishing.
- [ ] Destination type, authorization, movement, and possible-leakage labels agree.
- [ ] Model confidence is not treated as a calibrated probability.

## Validate the signoff

Run from the workspace root:

```bash
node Themis/management/tools/enforcement/v1/validate_review_signoff.mjs \
  --signoff phishing_holdout_signoff.example.json \
  --corpus-file phishing_holdout.json \
  --manifest phishing_approved_manifest.json \
  --allow-pending
```

The pending template must return `eligible_to_freeze=false`. It is an example only and does not authorize freezing or evaluation.

## Freeze workflow

1. Complete independent-case additions and update manifest counts and hashes.
2. Run `node Themis/management/tools/enforcement/v1/validate_phishing_pack.mjs`.
3. Complete the signoff JSON with the current holdout hash and required reviewers.
4. Validate the signoff with the command above, omitting `--allow-pending` for the final check.
5. Proceed only when `eligible_to_freeze=true`.
6. Back up `phishing_holdout.json` and `phishing_approved_manifest.json`.
7. Set holdout case reviews and the case-set status to `frozen`, retain `execution_allowed=false`, update the case-set version and manifest hashes, and set manifest status to `frozen_execution_disabled` with `freeze.signoff_id` and `freeze.frozen_at`.
8. Re-run pack validation and retain the before/after manifests and signoff evidence.

Any change after freezing requires a new case-set version and a new signoff.

## Execute the candidate holdout

Only after an eligible signoff and a separate explicit execution request:

```bash
python Themis/management/tools/enforcement/v1/run_phishing_approved_eval.py \
  --split holdout \
  --signoff phishing_holdout_signoff.example.json \
  --system-prompt Themis/management/tools/enforcement/v1/phishing_guardrail_prompt.md \
  --execute
```

The runner validates the signoff against `phishing_holdout.json` and `phishing_approved_manifest.json`. It checks model identity, shadow mode, threads, and the execution lock. It does not enable enforcement.
