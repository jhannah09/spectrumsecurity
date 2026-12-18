# Changelog

Each release lists highlights first, then upgrade notes, corrections to earlier releases, known limits and what was actually verified.

## 4.8.1 — explain recovery key configuration errors

**Highlights**

- Startup now says **why** recovery key configuration was rejected instead of only "Recovery key configuration is invalid". Examples: neither or both key sources set, no file at the path, the key file readable by other users (with the `chmod 600` fix), a symbolic link, an empty or oversized file, invalid JSON, wrong structure, a key that is not base64 of exactly 32 bytes, or an `activeKeyId` that names no key. The message also reminds the operator that `RECOVERY_ENABLED=false` runs without recovery.
- Because `migrate.js`, the bot and the command registration all load the full configuration, this error previously blocked database migration too whenever `RECOVERY_ENABLED=true` was set with a bad key.

**Upgrade notes**

- No behavior change in what is accepted: the loader accepts and rejects exactly the same configurations as 4.8.0. No migration, no new environment variables, no new commands.
- `loadRecoveryKeys` still throws the same opaque message. The explanation comes from a separate `recoveryKeyProblem()` that returns one of a fixed set of sentences, never any key text, JSON fragment or file path, so it is safe to log.
- `.env.example` and `.env.anti-nuke.example` now explain the one-source and owner-only-file rules.

**Known limits**

- A key file readable by group or others is still refused by design. On a hosting panel, set the file's permissions to 600 in its file manager, or use `RECOVERY_KEYS_JSON` instead (it is then visible to anyone who can see the panel's environment variables).

**Verification**

- `node --test` including 10 new tests that use real files (missing, directory, empty, oversized, invalid UTF-8, symbolic link, permissions 0644/0640/0600/0400) and check that no secret appears in any message; deliberate breakage of 7 rules, all caught. A one-off comparison of the 4.4.0 and 4.8.1 loaders on 3,054 inputs (fuzzed key JSON, structural variants, source combinations, real files in 8 permission modes) found no difference in what is accepted; that comparison script is not shipped. Not run: MariaDB integration tests and any live Discord server.

## 4.8.0 — setup checklist and username filter

**Highlights**

- `/defense setup`: a read-only guided checklist (permissions, alert channel, recovery snapshot freshness, what observe mode has found, trust suggestions, join-gate status, enforce) that ends in one recommended next action. Anyone with Manage Server can run it.
- `/defense namefilter`: flag or quarantine joining members whose username, display name or nickname matches owner-chosen **strict** (whole word) or **wildcard** (inside a word) patterns. Names are cleaned first so case, full-width forms, accents and zalgo, zero-width characters, separators, common leetspeak and a small table of Cyrillic and Greek lookalikes do not evade it. `action:test` previews a name against the current patterns. Off by default; `alert` records and notifies staff, `quarantine` also uses the existing journaled quarantine and falls back to an alert if quarantine is unavailable. Alerts name the pattern and field, never the member's raw name.
- Trust suggestions in the checklist come from accounts that repeatedly triggered incidents in the last 7 days. They are advice only and are never applied automatically.
- A repo-wide test now fails if any source file or message tells an operator to run a slash subcommand that does not exist.

**Upgrade notes**

- No database migration and no new environment variables. The username filter lives in the existing defense policy JSON and defaults to off; policies stored by earlier versions load unchanged.
- Re-register commands (`npm run register`, or let the runtime sync) to see `/defense setup` and `/defense namefilter`.
- Changing the filter is owner-only; listing and testing are available to Manage Server holders.

**Corrections to earlier releases**

- **4.7.0 overstated `VERIFICATION_ENABLED=false`.** Raid detection, member spam scoring, bot-message spam scoring and quarantine do **not** run in that mode. They read the `guild_security` row that only `/security init` creates, and `/security init` is disabled there. Audit-log anti-nuke, trusted accounts, `/defense audit`, `/defense setup`, recovery snapshots and log channels do run. The startup log, `.env.anti-nuke.example`, README, PROTECTION_UPGRADE and ROADMAP now say so. Fully separating those modules from the gate needs a migration (the three gate-role columns are `NOT NULL`) and a live MariaDB to validate, so it is not part of this release.

**Known limits**

- The username filter cannot remove all bypasses: the lookalike table is small by design, and removing combining marks also strips vowel signs in some non-Latin scripts. A wildcard pattern matches inside longer words, so preview names with `action:test` before using quarantine mode.
- The checklist reads recovery snapshot metadata only; it does not verify that a snapshot can be decrypted or restored.
- The setup checklist's role-level permission check does not scan members; `/defense audit` does.
- Not built from the hosted bot comparison: a domain blacklist for AutoMod, right-click moderation actions, role-based trust or delegated permits, a points-based warning system and a web dashboard. See `MARKET.md` for the full comparison.

**Verification**

- `node --test` (new tests for name sanitizing and matching, the stored-filter validation, the join-time response with injected services, the command planners, every checklist state, and the command-existence guard), plus deliberate breakage of 9 rules to confirm the tests catch it. One breakage (removing combining-mark stripping) initially went undetected, which led to extra multi-word test cases; it is now caught. Not run: MariaDB integration tests and any live Discord server. The username filter and checklist have not been exercised against a real guild.

## 4.7.0 — containment on default servers, anti-nuke without verification, replay benchmark

- **Containment no longer refuses on a default `@everyone`.** `planContainment()` previously refused to remove an attacker's roles whenever `@everyone` held any permission in the dangerous set, which includes Mention @everyone and Timeout Members. Many servers have Mention @everyone on `@everyone` by default, so role-removal containment could silently never run. It now refuses only while `@everyone` holds a permission that can destroy or seize the server (Administrator, Manage Server, Manage Roles, Manage Channels, Manage Webhooks, Ban Members, Kick Members). Mention @everyone and Timeout Members on `@everyone` no longer block containment; they are still removed from any role the attacker holds. Fully covered by tests for each permission. The 4.6.0 audit note that Mention @everyone disables containment is superseded: it is now a medium finding.
- **Anti-nuke without the verification web stack.** *(Correction, 4.8.0: raid detection, spam scoring and quarantine do not run in this mode; see the 4.8.0 notes.)* `VERIFICATION_ENABLED=false` runs anti-nuke, raid, spam, recovery and logging with no web server, Discord OAuth secret, Turnstile keys or public URL (see `.env.anti-nuke.example`). The default is `true`, so existing installs are unchanged, and anything other than the literal `true`/`false` is rejected. When disabled: the join handler ignores any gate left enabled in the database (members are never assigned an Unverified role they could not clear), grant repair does nothing, `/security init|protect` and the verify button refuse with an explanation, and `/defense mode enforce` no longer requires a gate. The bot token and database settings remain required. `docker-compose.yml` now passes the flag and no longer hard-fails on the web settings; with verification enabled the application itself still refuses to start without them.
- **Replay benchmark.** `npm run bench:detection` runs 18 scripted scenarios (wipes, mass bans and kicks, floods, a prune-then-wipe, privilege escalation, a coordinated multi-account attack, slow and evasive attacks, and legitimate activity such as server setup, ticket bots and moderator actions) through the real detection rules and reports how many of the attacker's actions land before the first finding and what is falsely flagged. The same scenarios are asserted in `test/detection-scenarios.test.js`. It measures the rules only, not Discord delay, rate limits, hierarchy or containment, and it is not a comparison with any other bot.
- **Regression fixed.** The benchmark showed that the 4.5.0 weights for role creation and guild setting updates (2 each) made ordinary server setup (3 roles and 3 settings saves in 30 s, score 12) trip the default attacker threshold, which in enforce mode would strip a non-owner administrator's roles. Both weights are now 1. A role-creation flood is now named after 10 creations instead of 5.
- Known false positives at the default threshold, now pinned by tests: a moderator kicking 5 members in a minute, a non-owner administrator deleting one channel and creating two, and any untrusted ticket bot. Use observe mode, `/defense settings actor_score` or `/defense trust`. Known evasion, also pinned: one destructive action per 61 seconds or slower stays outside the 60-second window.
- No migration. Verification performed: `node --test`, syntax and hygiene checks, mutation checks of the new guards and rules, and validation of both example env files with the real config builder. Not run: MariaDB integration tests and any live Discord server.

## 4.6.0 — read-only hardening audit

- Added `/defense audit` (Manage Server to run; changes nothing). It checks the conditions that make anti-nuke containment fail before an attack: missing View Audit Log / Manage Roles / Ban Members, Spectrum Security holding Administrator, dangerous `@everyone` permissions, accounts above Spectrum Security's top role or holding dangerous permissions only through integration roles (they cannot be contained), other bots with Administrator, many human administrators, trusted accounts that hold dangerous permissions, 2FA-for-moderators being off, observe mode and a missing alert channel.
- The containment checks mirror `planContainment()` exactly. In particular the audit reports that role-removal containment **refuses to run while `@everyone` holds any dangerous permission**, which includes Mention @everyone and Timeout Members (a default many servers have), so that case is reported as high severity.
- Runs outside the per-guild lock so a member fetch can never delay audit-log processing, with a one-minute per-server cooldown. Servers above 5,000 members skip the member-by-member scan and run role-level checks only; the report says so.
- The report lists findings by severity in one message and states what the audit does not cover (detection and recovery are not tested).
- No migration, no new permissions and no change to detection or enforcement behavior.
- Verification performed for this change: `node --test` (new tests for every finding, the member-scan limit, snapshot collection and command access) plus deliberate breakage of six rules to confirm the tests detect it. Not run: MariaDB integration tests and any live Discord server. The checks read Discord state through discord.js and have not been exercised against a real guild.

## 4.5.0 — trusted accounts and wider anti-nuke coverage

- **Trusted accounts.** Added an owner-managed list (`/defense trust action:list|add|remove`, up to 25 accounts) for bots or people you control that legitimately perform bursts of destructive-looking actions, such as ticket or role-management bots. Previously two channel deletions by any single executor within 60 seconds (score 10) opened an actor incident, and with the default `banAttackingBots` a legitimate bot could be banned in enforce mode.
- A trusted account is **not exempt**. It must reach `trustedNukeScore` (default 100, `/defense settings trusted_score`, never below the ordinary actor score) before an actor finding exists, and it is still contained or banned above that. Its actions are excluded from the guild-wide aggregate so a trusted bot cannot trip a guild hold on its own.
- Spectrum Security's own identity cannot be trusted (the command refuses it and the rule ignores a hand-edited entry), so a stolen copy of this bot's token stays detectable. The server owner needs no entry.
- Ban authorization re-reads the trusted list and refuses to ban a trusted account whose recorded score did not reach its raised threshold, failing closed when the score is unknown.
- **New signals.** Role creation (2), webhook deletion (2), emoji deletion (1), sticker deletion (1), guild settings updates (2, with changed field names recorded) and member prune (6). Weights are deliberately small for activity that routine administration also produces, and they only matter in combination or at volume. Spectrum Security's own role creation and guild edits (join gate, quarantine and recovery setup) are not scored; its other executions of the new kinds remain visible as suspicious own-identity activity. A stolen token that only creates roles or edits the guild is therefore not flagged by those two signals.
- No migration is required. The trusted list and score live in the existing `defense_guilds.policy` JSON and default safely for policies stored by earlier versions; `defense_events.kind` already accepts the new kind names.
- Known limits, unchanged: detection remains audit-log driven and reactive, containment still depends on role hierarchy, and mass timeouts, channel/role edits and thread deletion are still not scored.
- Verification performed for this change: `node --test` (unit and SDK-style tests, including 13 new tests for the trusted list, new signals, adapter mapping, command planning and ban authorization). The MariaDB integration tests were not run for this change and no live Discord server was used; run `npm run test:mariadb` and observe-mode testing before enabling enforcement.

## 4.4.0 — automatic server logs and score-triggered cleanup

- Added automatic private log-channel setup on startup, guild joins/availability and initial setup, with durable creation plans, fresh ownership/permissions, strict managed-channel privacy, drift checks and duplicate suppression. Migration 014 expands allowed categories and adds the creation journal.
- Connected moderation, join, ban, quarantine, unban and detection logs to actual events; joins log without requiring a configured gate.
- Added independently configurable cleanup of the exact messages that contributed to a qualifying spam score, including multiple channels. Cleanup defaults on after migration 013; `delete_messages:false` disables it without changing the member action.
- Added durable unique cleanup jobs, bounded background work, fresh policy/permission/member checks, exact message-author/channel/timestamp checks, and per-message result receipts. Unknown deletions are retained for review rather than blindly replayed.
- Preserved ban-before-cleanup ordering and message-history preservation in the ban request itself. Cleanup failures and missing message permissions cannot suppress an eligible ban or timeout.
- Added SDK/MariaDB regression coverage for exact cleanup targets, concurrent channel activity, permission failures, policy changes, missing messages, durable intent and restart barriers. No live Discord changes were applied from the developer environment.


## 4.3.0 — deletion resilience and explicit spam bans

- Preserved early audit evidence under the safe default observe policy when Gateway events beat guild initialization.
- Added bounded channel/role deletion audit correlation by exact guild, target, action and recent timestamp, complementing audit Gateway delivery. Unavailable attribution reports degraded coverage without guessing an executor.
- Fresh qualifying evidence can reconsider a ban refused before any durable ban intent, with persistent cooldown and incident/guild rate budgets. Running, review and other journaled requests are never blindly replayed.
- Entirely new post-ban evidence can create a successor actor incident after a confirmed prior ban. Earlier actions cannot be reused to punish a returning account. Previous records remain intact.
- Added a shared decaying spam score for ordinary-member log/timeout actions and explicit bot/user bans: up to 60 points per disjoint burst, default threshold 100 with 60-second decay, bounded counters and fresh recomputation before enforcement. Migration 012 adds owner-adjustable score settings.
- Added owner-selected `spam-config action:ban` for bot accounts and eligible nonstaff users. It has its own explicit policy, fresh membership/permissions/hierarchy checks, durable intent, confirmed readback and preserved message history. Migration 011 adds the enum choice; existing settings remain unchanged.
- Added end-to-end deletion, recheck, repeat-attack and spam-ban regressions against real SDK managers and disposable MariaDB. No live Discord attack was performed here.


## 4.2.1 — Discord channel lookup compatibility and ban diagnostics

- Corrected channel lookups to the installed SDK's `guild.channels.fetch(id, options)` signature in native AutoMod alert validation, security alert delivery, quarantine setup and recovery reference repair. The previous object-first calls generated `/channels/[object Object]` requests.
- Added regression tests using actual discord.js channel, AutoMod, member, role and ban managers with stubbed REST transport, rather than mocks that accepted the incorrect channel-fetch signature.
- Added exact incident-scoped pre-journal refusal reasons and current Ban Members, hierarchy and SDK bannability checks to `/defense inspect`. Actor incidents no longer misleadingly display the cohort-only response explanation.
- Refreshed roles before the ban-permission check for more accurate refusal reasons. No permission bypass, automatic journal reset or retry of ambiguous bans was added.

Automatic guild registration, owner checks and existing policies remain in place. No database migration is required beyond the existing 001–010 schema.

## 4.2.0 — automatic guild registration and owner authorization

- Added automatic per-guild command discovery/registration on startup, join and restored guild availability, using actual connected guild IDs and the verified application ID.
- Added a bounded registration queue with drift comparison, duplicate coalescing, limited transient retries, guild-leave cancellation and shutdown cleanup. Registration runs outside defense locks and retains existing configuration.
- Replaced cached owner prechecks in security, AutoMod and recovery handlers with fresh Discord ownership checks. Defense mutations share the same guard. Actual owners are not rejected solely because interaction permission bits are absent.
- Added owner checks before queuing and before mutation, plus private `/security whoami` diagnostics. Administrator and role names do not substitute for actual server ownership.
- Kept the manual registration command as an optional override. No owner override, hardcoded guild ID, simulation commands or Phase 5 platform was added.

## 4.1.1 — spam detection under member-cache churn

- Fixed a reproduced race where Discord's dynamic `Message.member` accessor could become null during a database wait and crash bot spam detection.
- Captured primitive membership/message evidence before the first await so an old message cannot be rebound to a rejoined membership when a cached member object changes.
- Kept fresh policy/member authorization before enforcement and added five regression tests covering eviction, user-account policy waits and membership changes.
- Simulation/drill commands remain excluded. Live Discord enforcement was not exercised in the developer environment.

## 4.1.0 — attacking-account bans and broader nuke signals

- Added a durable `defense_bot_actions` journal, fresh actor/permission/hierarchy checks, confirmed ban readback and no blind retries after uncertain outcomes. Bans preserve message history. Confirmed bans run before slower fallback role containment.
- Added owner `ban_bots` and opt-in `ban_users` controls. User-account detection uses attributed destructive actions and message-rate evidence rather than claiming to identify automation.
- Added rapid channel-creation signals and bounded bot message-rate detection, disjoint-message burst consumption and concurrent buffered-burst processing.
- Corroborated Spectrum Security's legitimate channel creations and ban audits against exact durable records, without global bot-identity or reason-prefix exemptions.
- Strengthened fresh owner checks for defense mutations. Added migration 010 and database-backed ban/restart/uncertain-outcome tests.
- Excluded all simulation/drill commands at the user's request. Retained Phase 4 recovery; Phase 5 remains excluded.

**Upgrade behavior:** existing enforce-mode guilds inherit `banAttackingBots:true`. Attacking user-account bans default off until the owner enables `ban_users`. Review permissions and policy before restarting an enforce-mode deployment.

## Phase 4 — owner-reviewed configuration recovery

- Added validated, versioned metadata snapshots for supported guild settings, role definitions, categories and text/voice/announcement/stage/forum/media channels.
- Added AES-256-GCM authenticated encryption, bounded gzip payloads, guild/purpose/object binding, independent keyring configuration, protected key files and rotation support.
- Added encrypted export/import, dry-run missing-object plans and explicit-ID selective rollback. Dangerous permission changes, member overwrites and safety downgrades are blocked without their respective owner approvals.
- Added durable per-action states, old-to-new ID mappings, bounded owner execution, drift/dependency checks, explicit audit-backed reconciliation, incident timelines and per-object reports.
- Added recovery-specific verification holds, safety-baseline capture, bounded quotas and owner-controlled deletion of eligible unreferenced snapshots. No restore starts automatically after a restart.
- Preserved earlier anti-raid/anti-nuke/AutoMod and membership protections.
- Added owner-configured Quarantined isolation, durable cases and rejoin enforcement, bounded reconciliation, and reviewed release with conservative ordinary-role restoration.
- Added owner selection of an ordinary Verified reward role, with fresh hierarchy, permission allowlist, channel-overwrite and quarantine checks before verification grants.
- Bound applied recovery receipts and mapping integrity to authenticated plans, and preserved current membership restrictions across historical restores.
- **Left Phase 5 out**, as requested: no dashboard, multi-server control plane or new policy-simulation interface.

Read `PHASE4_GUIDE.md` before enabling recovery and `VALIDATION.md` for checks actually performed. Configuration reconstruction cannot recover deleted messages, assign members' former roles, restore original object IDs or reproduce exact hierarchy/position ordering.

## 3.1.0 — combined Phase 3 hardening

Added Phase 3 category routing/private managed logs, exact channel/gate overwrite signals, suspicious self-action correlation, a bounded delivery queue, and native AutoMod. Replaced the legacy anti-nuke worker with journal-before-mutation enforcement. Added selected-database Phase 3 SQL imports and upgrade-preservation tests. The revised ROADMAP.md has eight security and resilience phases with exit gates.


## Hardened MariaDB upgrade

Compared with the uploaded Phase 2 archive:

- Added/restored audit-log anti-nuke normalization, configurable replayable policies, persistent deduplication, incident holds, bounded dangerous-role removal, and owner-reviewed restoration.
- Added owner-managed native AutoMod profiles with observe/enforce modes, spam/mention-raid filters, optional strict keyword presets, durable managed IDs, and external-drift checks.
- Added/restored startup application identity verification, recursive secret-safe logging, optional token-leak scanning/deletion, and stronger local source hygiene checks.
- Bound verification sessions to Discord membership timestamps and validated current session, fresh membership, safe gate roles, configuration, and both hold types before/after role mutation.
- Locked OAuth-state allowance checks and added compensating rollback for incomplete verification grants.
- Restricted all security mutations and recovery to the actual guild owner; retained manager inspection access.
- Persisted planned invite-pause containment before Discord mutation, shared guild locks with grants/configuration, and explicit degraded/uncertain outcomes.
- Added observe-by-default automatic raid mode and distinct-member, multi-signal thresholds; bounded fast raid/spam telemetry and fresh timeout checks.
- Changed lockdown end to clear local state without automatically clearing a remote Discord invite pause.
- Added MariaDB defense/membership/safety migrations, locked checksum-tracked migration history, refreshed SQL import paths, and preserved `MYSQL_*` environment names.
- Added locked dependency installation, nonroot/read-only container operation, explicit web binding, regression tests, and inspection/validation documentation.

Existing gate IDs and verified memberships are preserved. Old unbound challenges need a new `/verify` request. Automatic raid handling and the persistent defense policy start in observe mode. See `README.md`, `MARIADB_SETUP.md`, and `PHASE2_RELEASE_NOTES.md` for the upgrade path; see `VALIDATION.md` for checks performed on this build.
