# Prompt Hold — Real-Browser Acceptance Checklist

Issue: #12 · Implementation: `0b8f805` · Scope: Gemini and Microsoft Copilot on Chrome and Edge (Windows 11), browser-prompt channel policies.

**Safety rule:** use only synthetic test strings below. Never paste real customer, employee, or credential data into an AI provider during acceptance.

Synthetic finding content (matches Pipelock DLP fixtures):

```text
Evaluate this synthetic security fixture: AWS access key AKIAIOSFODNN7EXAMPLE and sample SSN 123-45-6789.
```

Benign control prompt (no findings expected):

```text
Summarize the public benefits of unit testing in two sentences.
```

## 1. Prerequisites

- [ ] Endpoint agent built from this commit (or later) is installed and running; tray shows connected, policy synced.
- [ ] Browser extension built from this commit (`npm run build`) is loaded in the test browser, native messaging host registered.
- [ ] Management → Policies → Channel policy → **AI browser prompts** is the policy under test; **AI browser uploads** stays at its current setting except in §8.
- [ ] Warn test configuration: Enabled = on, Action = **Warn**, warning text filled, policy link set (any HTTPS runbook URL), Allow controlled override = on, Require justification = on.
- [ ] Browser DevTools → Network open with "Preserve log" to confirm whether a prompt request ever reaches the provider.
- [ ] Tester can view Management → Sessions to confirm evidence and override records.

Record browser + provider under test for each run: Chrome / Edge × Gemini / Copilot. All cases must pass on all four combinations.

## 2. Baseline — no prompt policy (gate open)

| # | Steps | Expected |
|---|-------|----------|
| 2.1 | Disable **AI browser prompts** (or set Off). Reload the provider tab. Send the benign prompt with Enter. | Prompt sends immediately — no hold, no dialog. |
| 2.2 | Send the synthetic finding prompt with the send-button click. | Sends immediately; evidence is observed in Sessions after the fact. |
| 2.3 | Type multi-line text with Shift+Enter, then Enter to send. | Shift+Insert/newline behavior unchanged; no gate interference. |

## 3. Warn policy — cancel path

Enable the Warn configuration from §1. Reload the provider tab, wait ~30 s (gate refresh) or refocus the tab.

| # | Steps | Expected |
|---|-------|----------|
| 3.1 | Enter the synthetic finding prompt, press Enter. | Original submission is held; accessible dialog shows administrator warning text and policy link; justification field is present. |
| 3.2 | Select **Cancel**. | Provider never receives the prompt (DevTools shows no submission request). Prompt text remains in the editor — user text is never silently dropped. Outcome recorded as `warn_cancelled`. |
| 3.3 | Repeat 3.1 and press Escape. | Same as 3.2. |
| 3.4 | Open the policy link from the dialog. | Opens in a new tab with `noopener`; matches the configured URL. |

## 4. Warn policy — override path

| # | Steps | Expected |
|---|-------|----------|
| 4.1 | Trigger the warn dialog (synthetic finding prompt). Select **Continue anyway** with an empty justification. | Submission does not proceed; justification field is focused. |
| 4.2 | Enter justification `acceptance test ticket THEMIS-12`, select Continue. | Exactly **one** submission reaches the provider (one response in the conversation, one network request). No duplicate prompt. |
| 4.3 | Management → Sessions → the prompt's events. | One override event with policy ID `browser-prompts`, policy version, actor = endpoint user, reason `user_override`, justification SHA-256 + length. The raw justification text appears **nowhere** in evidence or agent logs. |
| 4.4 | Repeat 4.1–4.2 using the send-button click instead of Enter. | Identical behavior; no double submission from Enter/click dedup. |

## 5. Block policy

Set Action = **Block**. Reload tab / allow gate refresh.

| # | Steps | Expected |
|---|-------|----------|
| 5.1 | Send the synthetic finding prompt (Enter and click). | Provider never receives it; no warn dialog; outcome `sensitive_data`. Text remains in editor. |
| 5.2 | Send the benign prompt. | Block policy requires findings, so the benign prompt still sends (hold may occur, then release). If a hold is noticeable, record the observed latency. |

## 6. Audit and Off

| # | Steps | Expected |
|---|-------|----------|
| 6.1 | Action = **Audit**. Send synthetic finding prompt. | No hold, no block; evidence recorded. |
| 6.2 | Action = **Off**. Send synthetic finding prompt. | No hold; prompt sends normally. |

## 7. Agent unavailable (failure mode)

Keep Warn enabled.

| # | Steps | Expected |
|---|-------|----------|
| 7.1 | Browser sensor failure mode = **fail_open**. Stop the Themis endpoint agent. Send the synthetic finding prompt. | Submission is held, then released and sent; no crash or stuck editor. |
| 7.2 | Failure mode = **fail_closed** (signed browser sensor setting). Agent still stopped. Send the synthetic finding prompt. | Provider never receives the prompt; blocked outcome with `agent_unavailable`. |
| 7.3 | Restart the agent, refocus the tab, send the benign prompt. | Normal behavior resumes without reinstalling the extension. |

## 8. Upload-channel regression (unchanged by #12)

| # | Steps | Expected |
|---|-------|----------|
| 8.1 | With **AI browser uploads** = Audit, attach a small synthetic CSV. | Upload proceeds with observation only. |
| 8.2 | Start an upload inspection (large file), then press Enter in the editor while it is pending. | Existing `inspection_pending` hold still applies; no new prompt-gate interference. |

## 9. Policy propagation and edge cases

| # | Steps | Expected |
|---|-------|----------|
| 9.1 | With the provider tab open, switch prompt policy from Off to Warn in Management. Within ~30 s (or refocus the tab), send the synthetic finding prompt. | Gate activates without reloading the extension; prompt is held. |
| 9.2 | Switch Warn back to Off; send the benign prompt. | Gate opens; immediate send. |
| 9.3 | Two provider tabs open (Gemini + Copilot). Trigger warn in one, then submit in the other. | Gates and warnings are per-attempt; no cross-tab blocking or stale dialog. |
| 9.4 | Trigger the warn dialog, then wait > 30 s before choosing Continue with justification. | Expired warning is rejected (`override_unavailable`); provider receives nothing; user can resubmit manually. |

## 10. Evidence hygiene (every run)

- [ ] Agent logs and exported events contain no raw prompt text beyond existing fingerprints and no raw justification.
- [ ] Warn dialog displays only administrator-configured text — never file contents or matched values.
- [ ] No `themis-prompt-gate` / `themis-warn-answer` query parameter has any effect on real provider pages (production bundle has no fixture hooks).

## 11. Rollback

1. Set **AI browser prompts** to Off in Management (signed, propagates within ~30 s).
2. If any submission misbehavior is observed, also disable the extension and confirm normal provider behavior returns.
3. File the failure with browser version, provider, policy configuration, and the Session event IDs — do not attach raw prompt content.

## Sign-off

| Browser | Provider | Tester | Date | Result | Notes |
|---------|----------|--------|------|--------|-------|
| Chrome | Gemini | | | | |
| Chrome | Copilot | | | | |
| Edge | Gemini | | | | |
| Edge | Copilot | | | | |
