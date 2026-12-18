# Hardened MariaDB release notes

This release upgrades the uploaded `discord-sentinel-phase2-mariadb-localhost.zip` while preserving its MariaDB/local testing workflow and Phase 2 invite-pause/message-rate modules. Read `INSPECTION_REPORT.md` for the original findings and `VALIDATION.md` for the checks completed on this build.

## Main changes

- Restored the earlier audit-log anti-nuke adapter, versioned inspectable rules, durable event deduplication, defense incidents/holds, and role-action recovery journal.
- Restored token/application identity preflight, recursive secret redaction, and optional message-text token-leak deletion/alerts.
- Added owner-managed Discord-native AutoMod profiles: spam and mention-raid filtering, plus optional strict keyword presets; observe alerts or explicit block-and-alert enforcement. Managed rule changes are journaled and external drift requires review.
- Bound verification challenges to the current Discord membership and validated active session, safe empty gate roles, current settings, and both hold types before and after role grants.
- Restricted configuration, lockdown changes, and privilege recovery to the actual guild owner. Server managers retain inspection commands.
- Committed a planned raid state before attempting Discord's invite-pause mutation. Grants, raid transitions, and configuration use the shared guild lock.
- Changed automatic invite-pause handling to observe by default. The fast rule requires distinct joining members and both total-join and young-account thresholds; repeated delivery/rejoins cannot inflate its count within a window.
- Hardened message-rate timeout handling with fresh permission/configuration checks, durable detection, bounded state, and content-independent log-only defaults.
- Added MariaDB-compatible additive migrations, schema lock/checksum history, a lockfile, nonroot/read-only Docker operation, and explicit loopback binding for local HTTP.

## Behavior changes to review

1. **Reissue old challenges.** Unbound pre-upgrade sessions cannot grant Verified; members waiting on them must start `/verify` again. Existing Verified roles remain.
2. **Enable enforcement deliberately.** `/security raid-config mode:enforce` controls automatic invite pausing. `/defense mode value:enforce confirm:true` controls the separate persistent defense policy. Both begin in observe mode.
3. **Separate the holds.** Raid state expires or can be ended by the owner. Defense holds remain until enforcement incidents are resolved and the owner explicitly releases them. Both must be clear before a queued grant resumes.
4. **End is local.** `/security lockdown action:end confirm:true` ends Spectrum Security's local raid hold. It does not automatically clear Discord's remote invite pause; let it expire or review the pause directly in Discord. This avoids overwriting another operator's pause.
5. **Gate roles stay empty.** Verified and Unverified must remain distinct, unmanaged, editable roles with no guild permission bits; channel overwrites provide access.

## Upgrade

Stop the old process and back up the target database and private `.env`. Copy `.env` into this release. Prefer `npm ci`, `npm run migrate`, `npm run check`, `npm test`, `npm run security:check`, and `npm run register`, then start the new process. The migration account needs DDL permissions; the runtime account should not retain them.

For phpMyAdmin, select the existing database and import `phase2-upgrade.sql`. Create/select a new database before importing `discord-sentinel-mariadb.sql`; neither import should force a database name. After manual import, run the migration runner with DDL permissions once to establish checksum history. Full Windows/XAMPP instructions are in `MARIADB_SETUP.md`. Do not run the old and new bot simultaneously or downgrade without restoring a compatible backup.

## Scope

No dashboard, billing/licensing system, channel/message reconstruction, historical audit backfill, or continuous privilege re-containment loop is included. Existing webhook credentials are not revoked by role removal. Rate-based spam detection does not inspect message content; only the optional token guard requests Message Content access. No in-bot feature prevents token theft from a compromised host, and leaked credentials still require manual rotation.

Live community effectiveness and performance against commercial bots require the controlled scenarios in `BENCHMARK.md`; this release does not claim universal prevention or guaranteed future protection.
