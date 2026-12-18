# Spectrum Security 4.8 — setup checklist and username filter

`/defense setup` shows a read-only checklist with one recommended next step. `/defense namefilter` flags or quarantines joining members whose names match your strict or wildcard patterns, with sanitizing against common evasions and a `test` action to preview names first. Version 4.8 also corrects the 4.7 notes: with `VERIFICATION_ENABLED=false`, raid detection, spam scoring and quarantine do not run. See [CHANGELOG.md](CHANGELOG.md), and [MARKET.md](MARKET.md) for the comparison with the hosted bot?s 5.0.0 release notes.

## Spectrum Security 4.7 — containment on default servers, anti-nuke without verification, replay benchmark

Version 4.7 fixes role-removal containment refusing to run on servers whose `@everyone` can mention everyone, lets you run audit-log anti-nuke **without** the OAuth/Turnstile/web stack (`VERIFICATION_ENABLED=false`, see `.env.anti-nuke.example`; raid detection, spam scoring and quarantine are inactive in that mode because they need the gate record), and adds `npm run bench:detection`, a reproducible replay of 18 attack and legitimate-activity scenarios through the detection rules. It also corrects two detection weights that falsely flagged normal server setup. See [CHANGELOG.md](CHANGELOG.md). This release does not establish that it outperforms any other bot; [BENCHMARK.md](BENCHMARK.md) describes how to measure that.

## Spectrum Security 4.6 — read-only hardening audit

`/defense audit` inspects permissions, role hierarchy and 2FA and tells you which accounts Spectrum Security could not contain if they were hijacked. Run it before enabling enforce mode. It changes nothing. See [CHANGELOG.md](CHANGELOG.md).

## Spectrum Security 4.5 — trusted accounts and wider anti-nuke coverage

Version 4.5 adds an owner-managed **trusted account** list and six more anti-nuke signals. Legitimate bots that delete or create channels in bursts (ticket bots, role managers) no longer meet the default attacker threshold: `/defense trust action:add user:@Bot confirm:true` gives that account a raised threshold (`trustedNukeScore`, default 100) and removes its actions from the guild-wide aggregate. It is not an exemption, so a compromised trusted account is still acted on above that score, and Spectrum Security's own identity can never be trusted. New signals: role creation, webhook/emoji/sticker deletion, guild setting updates and member prune. No migration is required. See [CHANGELOG.md](CHANGELOG.md) before enabling enforcement, and use observe mode first.

## Spectrum Security 4.4 — automatic server logs and scored spam cleanup

Version 4.4 automatically creates private log channels on startup, guild join and initial setup: moderation, joins, bans, quarantine, unbans and detections, alongside raid, spam, verification and anti-nuke logs. Migration 014 records creation intents and expands the route constraints; migration 013 adds spam cleanup. Grant Manage Channels for setup. Existing managed IDs are reused; unknown creation results or changed permissions require owner review.

It also adds journaled cleanup of the exact messages that triggered the spam score. Cleanup works across channels, independently of the member log/timeout/ban action. It defaults on after migration 013 and can be disabled with `/security spam-config delete_messages:false`. The bot needs View Channel, Read Message History and Manage Messages in each affected channel. Earlier protection includes decaying spam scores, bounded channel/role deletion audit fallback, safe reconsideration of preflight-blocked bans on fresh evidence, new incidents for qualifying attacks after a confirmed prior ban, and an explicit `/security spam-config action:ban` option for bots and eligible ordinary users. Upgrade with `npm ci`, `npm run migrate`, then `npm start`; migrations 013–014 are required when upgrading from 4.3.0. Preserve your private environment and database.

The bot discovers each joined server ID and registers its commands automatically on startup, join and restored server availability. Runtime registration does not require `DISCORD_TEST_GUILD_ID`. All protected commands verify the current owner with Discord; `/security whoami` privately shows the reported owner ID and your invoking user ID. Stop the old process before starting this release. See [AUTO_REGISTRATION.md](AUTO_REGISTRATION.md) for setup and owner diagnostics.

Version 4.1 adds journaled bans for confirmed attacking bots, rapid channel-creation detection, and message-rate evidence from bot accounts. Automated user accounts receive the same destructive-action detection; the owner can opt into their automatic banning with `/defense settings ban_users:true`. Read [PROTECTION_UPGRADE.md](PROTECTION_UPGRADE.md) for setup, trigger thresholds and live testing. Simulation and drill commands are not included. Phase 5 remains excluded.

This release retains the **MariaDB, localhost, Discord OAuth2, Cloudflare Turnstile, anti-raid, anti-nuke, and native AutoMod** foundation and adds encrypted configuration snapshots, dry-run reconstruction plans, persistent ID mappings, incident timelines, and selective rollback. It also adds persistent member quarantine and an owner-selected ordinary-access verification role. It requires **Node.js 24.17+** and uses the `mysql2` driver with MariaDB; existing `MYSQL_*` environment variable names remain valid.

Automatic raid handling and the separate defense policy start in **observe mode**. Review [INSPECTION_REPORT.md](INSPECTION_REPORT.md) for the problems found in the upload, [VALIDATION.md](VALIDATION.md) for checks actually performed, and [SECURITY.md](SECURITY.md) for operational limits. This release does not establish market superiority or guarantee future attack prevention. [ROADMAP.md](ROADMAP.md) distinguishes implemented Phase 4 configuration recovery from future work. **Phase 5 is intentionally excluded:** this release does not build an administrative dashboard or multi-server control plane. Read [PHASE4_GUIDE.md](PHASE4_GUIDE.md) for recovery setup, owner workflow, and limits. [MARKET.md](MARKET.md) and [BENCHMARK.md](BENCHMARK.md) describe the comparison and live evaluation work. [REFERENCE_REVIEW.md](REFERENCE_REVIEW.md) records the source-level review of the self-hosted project supplied by the user.

## Upgrade an existing Phase 1, Phase 2, or Phase 3 installation

1. Stop the existing bot and back up its MariaDB database and private `.env`. Do not run old and new binaries against the same bot/database at the same time.
2. Extract this release into a new directory. Copy your existing `.env` into it; keep it private. Existing gate role/channel IDs and server settings are reused. Do not run `/security init` again for a configured guild.
3. Use a database account with migration permissions (`CREATE`, `ALTER`, `INDEX`, and ordinary data permissions), then run:

   ```sh
   npm ci
   npm run check
   npm test
   npm run migrate
   npm run security:check
   npm start
   ```

4. If using phpMyAdmin instead, select the **existing target database** and import `phase4-upgrade.sql`. See [MARIADB_SETUP.md](MARIADB_SETUP.md) for the import path and migration-history setup. The fresh-install SQL file is for a new installation.
5. Review `/security status`, `/security raid-status`, and `/defense status` in a private test server. Set a staff-only channel with `/security alerts channel:#staff`; it also configures the defense fallback. Use `/defense alerts` only when choosing a separate anti-nuke fallback.
6. Configure Discord-native AutoMod with `/automod setup profile:balanced mode:observe confirm:true`; use `profile:strict` if you want the additional content presets. Keep automatic features in observe mode while checking normal joins and staff activity. Enable only the enforcement modules you have tested. The owner can use `/security raid-config mode:enforce` for invite-pause automation and `/defense mode value:enforce confirm:true` for defense holds and eligible actor-role containment.

The migrations preserve existing verification/gate tables, add defense and managed AutoMod state, bind new challenges to a Discord membership, and add the safer raid lifecycle and persistent quarantine cases. Migration filenames/checksums are tracked under a database advisory lock. Do not edit an already-applied migration.

**Existing pending or successful-but-not-yet-granted challenges have no membership binding. They cannot grant Verified after upgrade; affected members must request a new `/verify` challenge.** Already verified members retain their roles. Use a separate migration account or remove DDL permissions from the runtime account afterward. An older binary does not honor the new holds and grant checks.

## First-time and localhost setup

Follow [MARIADB_SETUP.md](MARIADB_SETUP.md) for Windows/XAMPP, a new database, dedicated database users, and `.env.localhost.example`. The reference deployment uses MariaDB 11.4 LTS; consult `VALIDATION.md` for the versions actually tested. Older MariaDB/XAMPP versions need their own compatibility check.

In the [Discord Developer Portal](https://discord.com/developers/applications), enable **Server Members Intent**, configure the exact OAuth2 redirect, and invite the bot with the `bot` and `applications.commands` scopes. Core permissions are **View Audit Log**, **Ban Members** for automatic attacker bans, **Manage Roles**, **Manage Channels**, **View Channel**, **Send Messages**, and **Read Message History**. Place the bot role above Unverified, the selected verification role, Quarantined, and the staff roles it must be able to contain. Avoid Administrator. Invite pausing and native AutoMod configuration additionally need **Manage Server** and applicable Discord feature/API support; spam cleanup needs **Manage Messages** in affected channels, and optional spam timeouts need **Moderate Members**.

For a new guild, the actual server owner runs `/security init`, reviews the empty gate roles and verification channel, then `/security protect confirm:true`. The gate remains disabled until protection is applied successfully. Test denied channel access with another account.

The owner can choose an existing role with `/security verified-role role:@Members confirm:true`. This changes future successful verifications; existing members keep their roles. The selected role must be unmanaged, below the bot, distinct from Unverified and Quarantined, and limited to the reviewed ordinary chat, voice, and application-access permission allowlist. Administrative, moderation, invite-creation, audit-log, and unknown future permission bits are rejected, including unsafe role-specific channel allows. Unverified and Quarantined must retain zero guild permission bits. Role definitions and channel grants are checked freshly around assignment; external Discord changes still require monitoring and owner review.

`http://localhost:3000` is for testing **on the computer opening that URL**. Other members' phones/computers resolve localhost to their own devices. A community needs a reachable HTTPS hostname, the matching OAuth callback, and real Turnstile keys. The official always-pass keys in the localhost example provide no real bot protection and are rejected in production. `WEB_HOST` defaults to loopback; local HTTP cannot bind to a public/wildcard interface.

## Detection and response

| Module | Default trigger | Enforcement when explicitly enabled |
|---|---|---|
| Fast invite-pause raid monitor | 10 distinct joining members **and** 5 accounts younger than 3 days within 10 seconds | Persist a local verification hold, then attempt a five-minute Discord invite pause |
| Persistent defense join cohort | 12 distinct joins within 60 seconds, at least 60% younger than 7 days | Hold new verification grants; no individual punishment |
| Attributed nuke burst | At least two distinct action signals by the current executor, weighted score at least 10 in 60 seconds | Hold verification; ban an eligible confirmed attacker under the configured bot/user policy, otherwise attempt role/quarantine containment |
| Guild administrative burst | At least three audit entries, combined score at least 25 in 60 seconds | Hold verification; no guessed executor sanction |
| Message-rate monitor | Up to 60 points per disjoint 12-message burst within 8 seconds; default score 100 with 60-second decay | Log by default; the owner can select a five-minute timeout or a score-authorized confirmed ban; independently enabled cleanup deletes the scored spam messages |

The invite-pause monitor and persistent defense rules are separate controls. Repeated join delivery/rejoins by one member do not increase the fast monitor's distinct-member count within its window. Account age alone cannot trigger that rule. Its fast counters reset on process restart; persistent defense evidence, incidents, and holds are stored in MariaDB. Neither rule proves that a person is malicious. Legitimate events and bulk moderation can exceed thresholds; old-account raids and slow attacks can evade them.

The anti-nuke adapter uses delivered **Guild Audit Log Entry Create** events, with the event's own executor and target. Channel/role deletion Gateway events also trigger bounded audit-log correlation against the exact deleted target and action. Missing audit permission or unresolved attribution produces a degraded-coverage warning; it cannot authorize an inferred actor ban. It never attributes an action to whoever authored a recent unrelated audit entry. Unknown executors remain anonymous guild evidence. Signals include channel creation/deletion, role creation/deletion, bans, kicks, member prune, webhook creation/deletion, emoji and sticker deletion, guild setting updates, bot additions, permission escalation and gate-overwrite removal. Channel creation has weight 3; deletion 5; bans 3; kicks 2; webhook deletion 2; role creation, guild setting updates, emoji and sticker deletion 1; prune 6. Owner-trusted accounts are scored against `trustedNukeScore` instead (see `/defense trust`). Two disjoint qualifying message bursts contribute weight 6 each for bot accounts and owner-enabled user-account attacker detection. Event IDs are persistently deduplicated. See [PROTECTION_UPGRADE.md](PROTECTION_UPGRADE.md) for the default trigger examples and limitations.

## Discord-native AutoMod

The owner can select `balanced` or `strict` through `/automod setup`. Both profiles include Discord's spam filtering and a mention-spam rule with a five-mention limit and mention-raid protection. Strict adds Discord's profanity, sexual-content, and slur keyword presets. The rules run in Discord itself and can continue filtering while the bot process is offline; configuring/managing them still needs the bot and Discord API.

Start with `mode:observe` to send rule alerts to the configured private staff channel. `mode:enforce` adds Discord's block-message action. Review legitimate traffic before enforcing strict presets; they can reject wanted conversation and do not detect every scam or abusive message. Existing unrelated AutoMod rules are preserved. Managed rule IDs, expected rule definitions, and changes are journaled; externally changed or uncertain rules require owner review rather than silent replacement.

Use `/automod status` to inspect the managed configuration and `/automod disable` to disable only eligible Spectrum Security-managed rules. Native filtering does not require the bot to receive message contents. Only the optional token-leak scanner requests Message Content access.

## Holds and recovery

A verification grant checks the raid state, persistent defense hold, and active recovery state. Passing Turnstile during a hold does not grant access; accepted challenges remain queued. New challenges can be paused while an incident is reviewed. These holds do not revoke access from existing Verified members.

The raid lifecycle commits `planned` state before changing Discord. `active` or `degraded` state also holds grants until its deadline or an explicit local end. A missing permission/API failure produces a degraded result; it does not prove that invites were paused. An `observed` finding neither pauses invites nor creates a raid hold. A process crash cannot make an uncertain remote action safe to undo automatically.

`/security lockdown action:end confirm:true` ends the **local raid hold**. It deliberately leaves Discord's invite pause to expire, or the owner can clear it in Discord's own safety controls. Spectrum Security does not automatically clear a pause that another administrator/bot may have changed; Discord offers no atomic compare-and-swap for that read/write sequence.

Persistent defense holds require a separate review: inspect incidents, resolve all open enforcement incidents, then run `/defense release confirm:true`. Ending a raid does not release a defense hold, and releasing a defense hold does not end an active raid. Changing a module to observe mode does not restore roles or erase an existing hold.

Role containment saves a plan before mutation and records `planned → running → applied`. Owner-requested recovery uses `restoring → restored`. Failed or uncertain calls are retained for `review`; a call left `running`/`restoring` after a crash needs manual inspection. Restoration requires a resolved incident, a confirmed applied removal, the same membership, unchanged role permissions/hierarchy, and the expected remaining member roles. Privileges are never automatically restored. This existing containment role-action journal is separate from the new encrypted Phase 4 configuration recovery tools; neither restores message history or provides continuous anti-bypass enforcement.

## Member quarantine

The owner runs `/security quarantine-setup confirm:true` to create a Quarantined role, a private read-only `quarantine-info` channel, and channel restrictions. Inspect the result before use: partial setup stays degraded. Use `/security quarantine user:@Member confirm:true` for one reviewed member and `/security quarantine-status` or `/security quarantine-status user:@Member` to inspect configuration and cases. Applying quarantine journals role changes, removes manageable access roles, and invalidates old verification challenges. Nonreleased cases block new verification and grants, including after a rejoin or restart. A member holding the configured Quarantined role is also blocked even if its database case is missing.

After reviewing the account, the owner uses `/security quarantine-release user:@Member confirm:true`. By default this restores no saved access roles and returns the member to Unverified when the join gate is enabled; a new verification is required. Optional `restore_roles:true` only attempts saved ordinary-access roles from the same membership whose permission bits remain unchanged and whose current role and channel grants pass safety checks. Privileged, managed, missing, uneditable, and changed roles are skipped. Release does not clear independent raid, defense, or recovery holds.

Quarantine depends on Discord's effective permissions. Managed roles, member-specific overwrites, Administrator, ownership, and hierarchy can prevent isolation. Spectrum Security checks effective channel access and marks unresolved or uncertain cases `review`; an active database block alone does not remove existing Discord access. Inspect and correct the reported bypasses. Reconciliation and rejoin handling are bounded, asynchronous work, not an atomic barrier against external administrators or other bots.

## Phase 4 recovery

Recovery is opt-in with `RECOVERY_ENABLED=true` and a separate keyring supplied by **either** `RECOVERY_KEY_FILE` or `RECOVERY_KEYS_JSON`. Generate a new private key file using `npm run recovery:keygen -- --out .recovery-keys.json`; never include it in source archives or snapshot exports. Retain old key IDs when rotating keys. See [PHASE4_GUIDE.md](PHASE4_GUIDE.md) for POSIX/Docker file-permission requirements and the full command workflow.

Only the freshly checked actual server owner can use `/recovery`. Capture/export an encrypted snapshot, build and inspect a dry-run plan, then execute a confirmed batch of at most ten actions. Missing-object mode preserves existing objects. Selective rollback requires explicit IDs; privileged changes, personal overwrites and safety downgrades need separate approvals. Plans last one hour. Drift, unresolved dependencies and uncertain REST outcomes are reported, with no automatic retry or name-based adoption.

Supported configuration includes roles, categories and text/voice/announcement/stage/forum/media channels plus selected guild settings. Recreated objects receive new IDs. Exact hierarchy/positions, messages/posts/threads, member role assignments, asset bytes, webhook credentials and integrations are outside automatic reconstruction. `@everyone` and managed roles are never edited/recreated. The owner reviews ID mappings, unresolved references, and holds separately after recovery.

The original Phase 5 platform remains out of scope. There is no new admin website.

## Commands

Replies are private. Server managers can inspect status and incidents; the **actual guild owner** controls settings, enforcement, and recovery.

| Command | Purpose |
|---|---|
| `/verify` | Begin a private Discord OAuth + Turnstile challenge |
| `/automod setup profile:balanced mode:observe confirm:true` | Owner: configure alert-only native filters; choose strict/enforce only after review |
| `/automod status` | Inspect Spectrum Security-managed native rules |
| `/automod disable` | Owner: disable eligible Spectrum Security-managed rules; preserve unrelated rules |
| `/security init`, `protect`, `panel`, `settings`, `disable` | Owner: configure the join gate; `protect` and `disable` require confirmation |
| `/security verified-role role:@Members confirm:true` | Owner: select a safe role for future successful verifications; no existing-member migration |
| `/security quarantine-setup confirm:true` | Owner: create the Quarantined role, private information channel, and channel restrictions |
| `/security quarantine user:@Member confirm:true` | Owner: restrict one member, save a persistent case, and invalidate old challenges |
| `/security quarantine-release user:@Member confirm:true` | Owner: release to Unverified when the gate is enabled; optional `restore_roles:true` attempts eligible saved ordinary roles |
| `/security quarantine-status [user:@Member]` | Inspect quarantine configuration and recent cases, optionally for one member |
| `/security status`, `/security raid-status` | Inspect gate permissions, raid state, and thresholds |
| `/security raid-config mode:observe` or `mode:enforce` | Owner: tune/enable automatic invite-pause handling |
| `/security lockdown action:start confirm:true` | Owner: explicitly start an immediate local hold and invite-pause attempt |
| `/security lockdown action:end confirm:true` | Owner: end the local raid hold; remote pause is left to expire |
| `/security spam-config` | Owner: configure message count/window and `log`, `timeout` or `ban` action, decaying scores and `delete_messages` cleanup |
| `/security alerts` | Owner: set the raid/spam staff channel or disable channel alerts |
| `/defense status`, `settings`, `mode` | Inspect or owner-configure the separate persistent defense policy |
| `/defense alerts` | Owner: select the defense/token staff-alert channel |
| `/defense setup` | Read-only guided checklist with one recommended next step |
| `/defense namefilter action:list\|test\|mode\|add\|remove` | Owner changes; managers may list and test. Flag or quarantine joining members by name pattern |
| `/defense audit` | Read-only hardening audit: containment gaps, dangerous `@everyone` permissions, 2FA, admin bots |
| `/defense trust action:list\|add\|remove [user:@Account] [confirm:true]` | Owner: manage accounts you control that get a raised anti-nuke threshold; managers may list |
| `/defense incidents` | View incidents, open first |
| `/defense inspect id:<incident-uuid> page:1` | View evidence summary and paginated role-action IDs/states |
| `/defense resolve id:<incident-uuid>` | Owner: mark reviewed; roles and hold remain |
| `/defense release confirm:true` | Owner: release defense hold after enforcement incidents are resolved |
| `/defense restore id:<action-uuid> confirm:true` | Owner: restore one eligible recorded role removal after account review |

## Token protection

Log redaction and the startup token/application identity check are always active. The source hygiene check (`npm run security:check`) looks for configured secrets accidentally copied into project files; it is not a malware scanner.

Set `TOKEN_LEAK_GUARD=true` to scan accessible guild message **text** for supported token patterns and the bot's own configured token. Enable **Message Content Intent** where required and grant **Manage Messages** in monitored channels. The guard attempts deletion and sends metadata-only alerts without copying token values/message text into logs. Rate-based spam monitoring does not require Message Content Intent.

The scanner can miss unknown formats, attachments/images, inaccessible channels, and some embed fields. It can also produce false positives. Deletion does not invalidate a credential: reset any exposed token in Discord Developer Portal, update the private deployment secret, and review the account/host. No in-bot guard prevents token theft from a compromised host or malicious dependency.

## Public deployment and Docker

Use a real HTTPS origin and exact OAuth callback, production Turnstile keys restricted to that hostname, private database networking, and a trusted reverse proxy with request rate limits. For remote MariaDB, enable `MYSQL_SSL=true` with a trusted certificate. Keep `.env` out of source control, support bundles, and images.

Compose is optional when MariaDB already runs in XAMPP. The bundled production configuration starts MariaDB 11.4 and a nonroot, read-only bot container with dropped capabilities. Its internal `WEB_HOST=0.0.0.0` is published only on host `127.0.0.1:3000` for the reverse proxy.

```sh
docker compose build
docker compose up -d mariadb
docker compose run --rm bot node src/migrate.js
docker compose up -d bot
```

Run one active bot process. Named locks coordinate the bot's own operations; they do not make Discord and MariaDB transactional or provide a complete sharding/multi-region architecture. Audit work has priority over queued joins, but active REST calls cannot be preempted. Monitor queue saturation, DB errors, grant retries, degraded raid states, alert delivery, and uncertain action journals. Keep database backups and an owner-controlled recovery route.

The bot cannot contain the owner/higher-ranked members, recover deleted message history, revoke webhook credentials by removing a role, or protect while disconnected from the necessary services. Phase 4 can reconstruct supported missing configuration objects with new IDs, subject to permissions, dependencies and explicit owner review. See `VALIDATION.md` before enabling production enforcement.

## Phase 3 compatibility and routed logging

This build also incorporates the uploaded Phase 3 source. Category routes and historical anti-nuke records are preserved, while `/defense` replaces legacy `/security nuke-*` controls. Legacy trusted-user lists remain historical data and are not blanket exemptions. New defense policy starts in observe mode. Historical removal records are not automatically converted into restoration authority. Read `PHASE3_RELEASE_NOTES.md` before upgrade.

Use `/security alert-add category:raid channel:#private-staff`, `alert-remove`, `alert-list`, and `alert-test` to manage category routing. `/security logs-setup confirm:true` creates private managed channels for moderation, joins, bans, quarantine, unbans, detections, raid, verification, spam and anti-nuke notices; `logs-status` lists them. Alert tests are queued, so verify the actual destination. Join messages are batched; notification queues have hard limits and failures are logged without delaying containment. Native AutoMod alerts are managed separately and can include matched content.

Suspicious own-bot actions now enter detection. An expected role restore is exempt only when its exact target, added roles, reason, and timestamp match the durable restoration journal. Unexplained self activity needs owner investigation and out-of-band token reset; the bot cannot reliably contain a stolen copy of its own identity.
