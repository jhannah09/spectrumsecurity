# Sentinel QA plan

Scope follows [recon.md](recon.md), seven flows F01–F07. Run against the local clone only. The bot unit suite and dashboard build are automated; no test Discord, MariaDB, Redis, OAuth credentials, seeded owner data, Playwright package, or browser driver is configured here. Authenticated, multi-user, and Discord mutation checks therefore remain manual.

## Shared edge case key

Instantiate only applicable cases for each flow using its `Fxx-E##` ID. Expected behavior applies to every instance.

| Suffix | Case and expected result |
| --- | --- |
| E01 | Empty required value: reject clearly; make no mutation. |
| E02 | Maximum or overlong input: enforce documented bounds without truncation into a different value or server error. |
| E03 | Emoji and accented text: preserve valid display text and keep IDs/policy values correct. |
| E04 | Two tabs or concurrent operators: no cross-guild data leak; stale writes are rejected or reconciled. |
| E05 | Double click/retry: operation is idempotent or reports the existing result; no duplicate grant/action. |
| E06 | Back during a flow: no unintended write; restart remains possible. |
| E07 | Refresh mid-flow: persisted status is accurate and safe continuation is available. |
| E08 | Slow Discord/database/network response: bounded wait, useful error, no duplicate mutation. |
| E09 | Offline/dependency unavailable: fail closed for privileged writes and retain reviewable state. |
| E10 | Expired dashboard session: prompt sign-in; do not use stale credentials. |
| E11 | Second owner/account: only that account’s owned guilds and records are visible. |
| E12 | UTC, local time, DST boundary: timestamps remain unambiguous and ordering stable. |
| E13 | Mobile width: controls and review content remain usable without horizontal overflow. |
| E14 | Keyboard only: every action is reachable, focus remains visible, confirmation is operable. |
| E15 | Screen reader: controls and state have understandable labels and status announcements. |

## Flows

### F01 — Configure gate

- **F01-H1:** Run `/security init`, confirm setup, configure gate role/channel and thresholds, satisfy role hierarchy, then enable protection. Expect a visible setup result and the gate panel with gate state enabled.
- **Edges:** F01-E01–E15. Apply empty/invalid role and channel, Unicode channel names, repeated setup, stale panel, dependency outage, owner-session expiry, and alternate guild ownership checks.
- **Negative:** F01-N1 wrong Discord OAuth password/session: no authenticated dashboard access. F01-N2 declined card: N/A (no payment flow). F01-N3 missing Manage Server or bot role hierarchy: reject and leave gate disabled. F01-N4 deleted role/channel: report repair needed; do not claim protection enabled.

### F02 — Verify member

- **F02-H1:** Open S02, complete S03 before expiry, receive the intended role, and confirm the grant is recorded. Expect access only after valid completion.
- **Edges:** F02-E01–E15. Cover blank/long challenge inputs, duplicate submissions, refresh/retry, expired challenge, Discord/API outage, rejoin and stale membership, and UTC expiry display.
- **Negative:** F02-N1 wrong password: N/A (member verification does not authenticate a password). F02-N2 declined card: N/A. F02-N3 missing bot role permission/hierarchy: no grant; queued work is visible for repair. F02-N4 deleted gate/grant role or membership: reject stale grant and expose repair state.

### F03 — Review attack and release

- **F03-H1:** Open S04, inspect incident evidence, resolve the incident, then release the hold only after other enforcement incidents are closed. Expect a recorded actor/action and hold state update.
- **Edges:** F03-E01–E15. Cover empty/malformed incident ID, long evidence, repeated resolution, competing reviewers, stale revision, refresh, outage, second-owner scope, and UTC event ordering.
- **Negative:** F03-N1 wrong dashboard password/session: no case access. F03-N2 declined card: N/A. F03-N3 non-owner or insufficient Discord permissions: no write. F03-N4 deleted incident: show not found and do not release a hold based on stale UI.

### F04 — Quarantine and release

- **F04-H1:** Quarantine a member, inspect S05 status, then release. Expect roles snapshotted/stripped, quarantine role assigned, and eligible roles restored on release.
- **Edges:** F04-E01–E15. Cover already quarantined member, duplicate command, role changes while held, hierarchy failure, refresh, outage, concurrent operator, mobile/keyboard/screen-reader status review.
- **Negative:** F04-N1 wrong password: N/A. F04-N2 declined card: N/A. F04-N3 non-owner/unauthorized actor or role hierarchy failure: deny mutation. F04-N4 deleted member/role: keep an auditable partial state and do not silently claim restoration.

### F05 — Recover deleted objects

- **F05-H1:** Open S06 recovery plan, inspect each proposed object, execute an eligible recovery, and read the report/ID mapping. Expect a scoped result and ambiguous actions marked for reconciliation before retry.
- **Edges:** F05-E01–E15. Cover empty/oversized plan, duplicate execute, stale plan, refresh after partial execution, slow/outage Discord, concurrency, timezone ordering, and accessible review of warnings.
- **Negative:** F05-N1 wrong password: N/A. F05-N2 declined card: N/A. F05-N3 missing owner/confirmation/permission: no execution. F05-N4 deleted source object or already-recreated target: report conflict; never duplicate blindly.

### F06 — Tune Heat policy

- **F06-H1:** Select S07 guild, edit S08 settings in S09, save, refresh, and verify persisted policy/revision. Expect stale revisions rejected and current values displayed.
- **Edges:** F06-E01–E15. Cover missing/out-of-range thresholds, very long or Unicode values, simultaneous tabs, double save, stale form, session expiry, offline save, second account, responsive and assistive use.
- **Negative:** F06-N1 wrong Discord OAuth password/session: deny dashboard data/write. F06-N2 declined card: N/A. F06-N3 non-owner or denied database write: reject and retain prior settings. F06-N4 deleted guild/settings row: show unavailable; do not recreate from stale form.

### F07 — Review and release bypass

- **F07-H1:** Open S08 case, inspect reference, use S10 release with explicit confirmation, then verify release state. Expect fresh owner and guild checks before the write.
- **Edges:** F07-E01–E15. Cover missing confirmation/reference, malformed/long IDs, duplicate release, competing owner changes, stale page, expired challenge, offline dependency, second account, timestamps and accessibility.
- **Negative:** F07-N1 wrong dashboard password/session: deny access. F07-N2 declined card: N/A. F07-N3 changed ownership or insufficient permission: deny release. F07-N4 deleted/expired reference: show not found/expired and make no write.

## Execution record

- Bot syntax check: passed.
- Bot unit suite: 759 total, 748 passed, 11 skipped, 0 failed. Skips are 7 MariaDB integration tests (no test database enabled), 3 POSIX-only key-file tests, and the symlink traversal test (`EPERM` on this Windows host). The rich-embed redaction assertion now matches the current embed payload.
- Dashboard production build: passed.
- Local dashboard guest HTTP smoke: passed (HTTP 200; overview heading and Discord sign-in link present).
- Playwright guest dashboard: 2 passed; console errors and 5xx responses fail the run; axe reported no violations on desktop or mobile; keyboard focus and mobile horizontal overflow checks passed.
- Not executed: authenticated dashboard workflows, live database/Redis migrations, Discord commands/events, OAuth callback, true two-account isolation, axe scans on authenticated screens, and screen-reader pass. See `e2e/README.md` for prerequisites and click-through checklist.
