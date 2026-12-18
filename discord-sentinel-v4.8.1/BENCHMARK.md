# Validation and comparison protocol

Live Discord comparisons have not been performed for this release. There are no measured competitor rankings, live containment-latency figures or production false-positive rates. Local tests exercise code and mocked failures; they do not establish effectiveness against every raid or nuke.

## Reproduce local checks

From the extracted project root, use the Node.js version required by `package.json`:

```sh
npm ci
npm run check
npm test
```

These checks do not require a live Discord bot token. Preserve the full test output and the package-lock hash with a test report. To run the core detection, adapter and verification-grant regression tests separately:

```sh
node --test test/defense-policy.test.js test/defense-adapter.test.js test/verification-grant.test.js
```

The local suite is intended to verify deterministic decisions, malformed-policy rejection, duplicate evidence handling, actor attribution, role hierarchy checks and verification-grant safety. Check the actual test output for what passed. MariaDB persistence has a separate opt-in suite (`SENTINEL_MARIADB_TEST=1 npm run test:mariadb`) against a disposable local `sentinel_test` database on port 33317. See VALIDATION.md for checks performed on this build. Real Gateway delivery, OAuth redirects, Turnstile and Discord REST permissions still require private-server integration testing.

## Local detection replay (rules only)

`npm run bench:detection` replays the scripted scenarios in `scripts/detection-bench.js` through the real `evaluateDefense` rules and prints, per attack, how many of the attacker's actions had been performed when it was first named, and per legitimate scenario whether it was flagged. `test/detection-scenarios.test.js` asserts the same results. Use the identical scenarios on a disposable server when comparing another bot, so both are measured against the same actions. This replay excludes Gateway and audit-log delay, REST rate limits, role hierarchy and containment time, so "actions before finding" is a lower bound on damage, not a containment time. Record those separately in the live matrix below.

## Live test setup

Use a disposable Discord server you own and explicitly authorize for these tests. Use official bot APIs and controlled test accounts; do not use user-token automation. Keep real community members and production credentials out of the test server.

1. Record the date, code revision/archive checksum, Node.js and dependency versions, database version, deployment region and network conditions.
2. Record the bot's role order, permissions, enabled intents, channel overwrites, policy and gate settings. Place test operators below the protection bot.
3. Apply migrations, register commands, configure the join gate and run observe mode first. Confirm that sensitive test channels require verified access.
4. Preserve an owner-controlled recovery path. Create only disposable channels/roles and consenting test members for destructive-action tests.
5. For each scenario, record the initial server state, exact event sequence and timing, expected rule/action, observed result, incident/action IDs and any API errors. Redact credentials and verification links from exported evidence.
6. Reset state between runs. For comparisons, run one protection product at a time against equivalent scenarios and comparable permissions/settings. Record free/paid tier and product version where available. Do not infer the behavior of undocumented competitor internals.

## Scenario matrix

| Scenario | Expected behavior to verify |
| --- | --- |
| Ordinary joins and a legitimate event-driven join burst | Observe ordinary activity; measure whether legitimate bursts incorrectly trigger holds. Account age alone must not trigger sanctions. |
| Burst of joins with the configured young-account ratio | Record the explainable raid finding. In enforce mode, new verification role grants remain held until owner review; no joining cohort is mass-banned. |
| Existing or compromised aged accounts | Record whether the chosen policy detects the sequence. Document misses rather than presenting age-based detection as comprehensive. |
| Repeated channel/role deletion by one controlled operator | Attribute the exact audit actor, create an incident, attempt a policy-authorized confirmed ban first and otherwise contain eligible dangerous roles after the actor threshold is met. Exercise missing audit Gateway delivery, exact-target fallback and degraded attribution. Record damage already completed. |
| Activity spread across multiple controlled operators | Verify aggregate scoring and hold behavior. An aggregate finding must not sanction a guessed actor without that actor's own evidence. |
| Privilege grants, bot additions and webhook creation | Distinguish risky additions from benign edits/removals. Confirm the configured evidence thresholds and coverage, including cases that remain below threshold. |
| Legitimate moderator cleanup or server migration | Measure false positives in observe mode. Tune documented settings, then repeat without changing the scenario mid-comparison. |
| Duplicate, delayed, reordered or stale audit evidence | Replay locally with controlled timestamps; confirm deduplication, time-window boundaries and rejection of stale or unattributed evidence. Live delivery order is not under the tester's control. |
| Owner, equal/higher role, managed role or dangerous `@everyone` permission | Containment is blocked or reported with a clear limitation. No false claim that an unmanageable actor was contained. |
| Verification during a hold, disabled gate, or changed membership | No stale successful challenge grants access to a new membership. Pending grants remain safely pending or fail closed according to the current state. |
| Restart before/after evidence commit and role API response | Incident/hold state survives. Review the durable journal; uncertain mutations must not cause blind privilege restoration. |
| Database failure, Discord API failure and rate limiting | Capture errors and recovery behavior. No successful action should be reported without evidence; preserve rate-limit handling and bounded work. Simulate HTTP failures in mocks rather than deliberately flooding Discord. |
| Restore after permissions or member roles change | Restoration is refused or requires review when current state conflicts with the saved snapshot. Only roles removed by the recorded action may be restored. |

## Token protection checks

Use synthetic, nonworking fixture values. Never publish a working bot token to test a detector.

- Put a token-shaped fixture in a controlled message with scanning enabled. Confirm the configured deletion/alert behavior, attribution and permission failures. Verify the alert does not repeat the fixture.
- Disable scanning and confirm the deployment's documented opt-in behavior. Verify required message intents/permissions; record unsupported or inaccessible channels.
- Feed fixture secrets through nested log fields and error strings. Inspect captured stdout/stderr and stored incident evidence for unredacted secret values.
- Configure a mismatched application/bot identity using a test setup. Confirm startup identity validation prevents the wrong identity from being accepted, without printing the configured token.
- Test near matches and ordinary code examples for false positives. Token-shaped detection cannot prove validity, detect every possible credential format, or revoke a leaked credential. A real leak still requires token rotation through the provider.

## Metrics

Measure each repeated scenario from a fresh, documented initial state. Use at least 30 repeats for an exploratory latency percentile and disclose the sample count; larger samples are needed for stable tail estimates.

| Metric | Definition |
| --- | --- |
| Damage before containment | Number of completed unwanted actions before the actor loses the relevant ability. Report irreversible deletions separately. |
| Detection latency | First relevant action timestamp to persisted incident timestamp. Also report receive-to-incident latency so Gateway delay is visible. |
| Containment latency | First relevant action timestamp to confirmed role-removal completion. Report Gateway receipt-to-completion separately and disclose clock uncertainty. |
| P50/P95 latency | Median and 95th percentile of successful eligible runs. Report blocked/failed/timed-out runs separately; do not silently exclude them. |
| False-positive rate | Legitimate scenarios producing an incorrect hold or containment, divided by legitimate scenarios tested. Separate alerts from mutations. |
| Detection rate | Intended attack scenarios detected, divided by attack scenarios tested, broken down by scenario. Disclose misses and the tested policy. |
| Recovery correctness | Correctly restored eligible changes, refused conflicts, missing journal entries and uncertain outcomes. |
| Resource use | Peak process memory, database workload/latency, queue backlog and Discord API requests per scenario. |

Thresholds deliberately allow some actions before detection. A low latency measured after the threshold is reached must not be described as preventing the initial actions. A held verification flow does not contain already verified members or stop an attacker with independent privileged access.

## Results template

```text
Run date / server:
Code revision or archive SHA-256:
Node / dependencies / MariaDB:
Product and tier / policy / permissions:
Scenario and sample count:
Local check output:
Integration and live checks actually performed:
Damage before containment:
Detection latency P50 / P95:
Containment latency P50 / P95:
Blocked / failed / timed-out runs:
False positives / legitimate scenarios:
Detected / attack scenarios:
Recovery conflicts and uncertain actions:
Resource measurements:
Evidence files with secrets removed:
Known gaps and follow-up:
```

Leave unmeasured fields as **not measured**. Preserve raw, redacted evidence and enough configuration detail for another operator to reproduce the result. Publish conclusions only as broad as the tested coverage supports.

The gated roadmap and refined performance definitions are in `ROADMAP.md`. The p95 targets remain objectives until the matched live workloads and failure drills have been run.
