# Sentinel 4.8.1 security inventory
17 December 2026 · Discord and web · guild owners, staff and joining members

**Core loop** — Configure protection, observe joins and activity, contain confirmed threats, review evidence and release restrictions safely.

## Sources and scope

| Evidence | Use |
|---|---|
| [Registry](../discord-sentinel-v4.8.1/src/discord/command-registry.js) and [runtime](../discord-sentinel-v4.8.1/src/index.js) | Builders, listeners and dispatch |
| [Migrations](../discord-sentinel-v4.8.1/migrations/) and [schema](../discord-sentinel-v4.8.1/discord-sentinel-mariadb.sql) | MariaDB tables and keys |
| [Web server](../discord-sentinel-v4.8.1/src/web/server.js) and [roadmap](../discord-sentinel-v4.8.1/ROADMAP.md) | Member endpoints and deferred administration |
| [Wick features](https://docs.wickbot.com/intro/features/) | Public v5.3.0 behavior for containment, panic, restoration and Heat |
| [Wick docs](https://docs.wickbot.com/) and [website](https://wickbot.com/) | Dashboard entry point. Private screens and settings unverified |
| [Sentinel release notes](../discord-sentinel-v4.8.1/README.md) and [comparison](../discord-sentinel-v4.8.1/MARKET.md) | Deployment constraints and prior comparisons |

In [features.csv](features.csv), clone means implementation status. **done** means present in source, even if optional. **todo** means new work. Original identifies the basis for each row. Priorities are proposed. Paths below start in discord-sentinel-v4.8.1. This is a static inventory without live Discord, database or authenticated dashboard tests.

## Commands

Both manual and automatic registration use the same five builders. Each leaf below has its own CSV row with its builder description.

| Command | Subcommands | Source under src/discord |
|---|---|---|
| /verify | Standalone | commands.js |
| /security | init, protect, status, whoami, panel, settings, disable, raid-status, raid-config, lockdown, spam-config, alerts, alert-add, alert-remove, alert-list, alert-test, logs-setup, logs-status, verified-role, quarantine-setup, quarantine, quarantine-release, quarantine-status | commands.js |
| /defense | status, mode, settings, alerts, trust, setup, namefilter, audit, incidents, inspect, resolve, release, restore | defense-commands.js |
| /automod | setup, status, disable | automod.js |
| /recovery | status, snapshot, list, export, import, delete, plan, inspect, execute, reconcile, cancel, report, timeline | recovery-commands.js |

## Discord events

| Listener | Runtime responsibility | Source |
|---|---|---|
| ClientReady | Initialize startup services, command sync and logs | src/index.js#L47 |
| GuildMemberAdd | Queue join alert, assess raid and defense signals, reapply active quarantine before the gate | src/index.js#L69 |
| GuildCreate | Register guild commands and arrange logs | src/index.js#L130 |
| GuildAvailable | Repeat guild setup when available | src/index.js#L131 |
| GuildDelete | Drop queued sync and log setup | src/index.js#L132 |
| GuildMemberRemove | Invalidate the matching membership challenge without clearing a newer join | src/index.js#L133 |
| GuildAuditLogEntryCreate | Run defense attribution and moderation logging independently | src/index.js#L146 |
| MessageCreate | Check token exposure, member spam and bot spam | src/index.js#L162 |
| ChannelCreate | Apply new-channel protection | src/index.js#L168 |
| ChannelDelete | Look up deletion audit evidence | src/index.js#L172 |
| GuildRoleDelete | Look up role deletion evidence | src/index.js#L176 |
| InteractionCreate | Dispatch commands and verification button gate:start | src/index.js#L181 |

## MariaDB models

High confidence from 001-014 and src/migrate.js. Keys below describe logical relationships, without assuming foreign key enforcement. Guild IDs scope settings, routes and evidence. A guild/user pair identifies a gate or quarantine record. membership_ms distinguishes successive joins. Incidents group response actions. Recovery plans connect snapshots to actions and ID mappings.

| Table | Selected fields after upgrades | Created by |
|---|---|---|
| guild_security | guild_id, enabled, unverified_role_id, verified_role_id, verification_channel_id, min_account_age_days, captcha_timeout_seconds, captcha_max_attempts, captcha_reissue_cooldown_seconds, auto_protect_new_channels, created_at, updated_at, raid_enabled, raid_join_threshold, raid_young_threshold, raid_window_seconds, raid_young_age_days, raid_duration_seconds, spam_enabled, spam_threshold, spam_window_seconds, spam_action, alert_channel_id, raid_mode, quarantine_role_id, quarantine_channel_id, quarantine_enabled, spam_score_threshold, spam_score_window_seconds, spam_delete_messages | 001_mariadb.sql |
| captcha_sessions | guild_id, user_id, session_id, ticket_hash, browser_hash, attempts, status, issued_ms, expires_ms, locked_until_ms, validating_since_ms, validation_nonce, last_error, updated_ms, membership_ms | 001_mariadb.sql |
| oauth_states | state_hash, nonce_hash, ticket_hash, expires_ms | 001_mariadb.sql |
| security_events | id, guild_id, actor_id, event_type, details, created_at | 001_mariadb.sql |
| raid_states | guild_id, status, expires_ms, pause_owned, expected_invites_until_ms, reason, triggered_by, updated_ms | 002_phase2_mariadb.sql |
| defense_guilds | guild_id, policy, hold, updated_ms | 003_defense.sql |
| defense_events | guild_id, event_id, actor_id, kind, occurred_ms, payload | 003_defense.sql |
| defense_incidents | id, guild_id, rule_id, actor_id, scope_key, mode, evidence, status, created_ms, resolved_ms | 003_defense.sql |
| defense_actions | id, incident_id, guild_id, actor_id, role_id, snapshot, status, last_error, created_ms, updated_ms | 003_defense.sql |
| managed_automod_rules | guild_id, slot, rule_id, status, definition, updated_ms | 006_native_automod.sql |
| guild_alert_channels | guild_id, category, channel_id, created_at | 007_alert_channels.sql |
| guild_log_channels | guild_id, category, channel_id, parent_id, created_at | 007_alert_channels.sql |
| recovery_snapshots | id, guild_id, actor_id, label, created_ms, key_id, payload, summary | 008_recovery.sql |
| recovery_restore_plans | id, guild_id, snapshot_id, safety_snapshot_id, actor_id, status, created_ms, expires_ms, updated_ms, payload, reference_report | 008_recovery.sql |
| recovery_restore_actions | id, guild_id, plan_id, ordinal, kind, old_id, target_id, status, last_error, details, updated_ms | 008_recovery.sql |
| recovery_restore_mappings | guild_id, plan_id, object_kind, old_id, new_id, status, updated_ms | 008_recovery.sql |
| quarantined_members | guild_id, user_id, case_id, status, role_id, member_joined_ms, saved_roles, journal, source, created_ms, updated_ms | 009_quarantine.sql |
| defense_bot_actions | id, incident_id, guild_id, actor_id, status, last_error, created_ms, updated_ms | 010_bot_bans.sql |
| spam_cleanup_jobs | id, fingerprint, guild_id, actor_id, membership_ms, triggered_ms, status, payload, result, created_ms, updated_ms, last_error | 013_spam_cleanup.sql |
| guild_log_channel_plans | guild_id, category, id, owner_id, status, channel_id, parent_id, last_error, created_ms, updated_ms | 014_automatic_logs.sql |
| schema_migrations | filename, checksum, applied_at | src/migrate.js |

## Coverage and constraints

- **Anti-nuke** already scores audit activity and can hold verification. Aggregate evidence alone cannot identify a culprit. Wick-style automatic quarantine and panic recovery would extend existing owner-led actions.
- **Quarantine** persists across rejoins. Add explicit bypass detection for unauthorized releases and permission changes. Check legitimate releases against the action journal.
- **Verification** already covers the requested member gate. GET / or /verify accepts a ticket, /auth/discord and /auth/discord/callback bind identity, and POST /api/verify submits the challenge. GET /healthz is operational only.
- **Heat** currently awards up to 60 points per distinct message burst, with default threshold 100 and linear decay over 60 seconds. Native AutoMod runs separately. Wick describes per-message factors and adaptation to activity. Its private weights are unknown.
- **Dashboard** remains new work. Keep administrator authority separate from member verification. Proposed records (low confidence) include an expiring admin session linked to a Discord user and an audit record linking actor, guild, policy revision and outcome. Reuse existing guild settings and incident journals.

Deployment caveat — VERIFICATION_ENABLED defaults to true. Disabling it removes the web gate and blocks fresh gate setup. Despite conflicting disabled-mode messages in src/index.js, raid, member spam and quarantine depend on guild configuration. Check existing rows on upgraded deployments. The join handler checks outstanding quarantine before checking the verification switch.

## Interaction surfaces

These are functional views inferred from code or proposed for development. No private Wick screens were observed.

| ID | View and entry | Purpose and controls | States |
|---|---|---|---|
| S01 | /defense setup or audit | Readiness checklist and permissions | missing access, ready |
| S02 | /security panel or /verify | Start member challenge by button or command | disabled, issued, cooldown |
| S03 | /verify with ticket | OAuth redirect and Turnstile | pending, expired, rejected, granted |
| S04 | /defense incidents and inspect | Evidence list and action IDs | empty, open, resolved |
| S05 | /security quarantine-status | Review isolation and release | active, released, failed |
| S06 | /recovery plan and inspect | Preview changes and confirm execution | blocked, ready, reconciled |
| S07 | Proposed dashboard sign-in | Login and guild selector | loading, denied, no guilds, selected |
| S08 | Proposed guild overview | Protection status and incident table | empty, loaded, stale, error |
| S09 | Proposed policy editor | Thresholds, toggles and save confirmation | invalid, conflict, saved |
| S10 | Proposed case detail | Evidence, role changes and release confirmation | pending, denied, completed |

Reusable controls include command choices and confirmation flags (S01, S04–S06), evidence lists (S04, S08, S10) and restricted actions (S05, S06, S09, S10). Check keyboard access and narrow layouts for every web view.

## Flows

Counts estimate intentional commands or selections, excluding typing, redirects and variable challenge prompts.

| ID | Goal and path | Actions | Failure boundary |
|---|---|---:|---|
| F01 | Configure gate via S01 → init → protect → S02 panel | 4 | Fix hierarchy before enabling |
| F02 | Verify via S02 → S03 → Discord grant | 3 | Reject stale membership or held grants |
| F03 | Review attack via S04 list → inspect → resolve → release | 4 | Other open enforcement incidents block release. Restore roles separately |
| F04 | Isolate via quarantine → S05 status → release | 3 | Review roles that cannot safely be restored |
| F05 | Recover via S06 plan → inspect → execute → report | 4 | Reconcile ambiguous results before retry |
| F06 | Tune Heat via S07 guild → S08 settings → S09 edit → save | 4 | Reject stale policy revisions |
| F07 | Review bypass via S08 case → S10 release → confirm | 3 | Recheck owner and guild before writing |

## Size and boundaries

L for the combined additions. The hardest parts are reliable actor attribution under delayed audit events, calibrating Heat without silencing ordinary users, and isolating administrative access across guilds. Exclude private Wick algorithms, branding, internal services, user data and general moderation commands. Next use /replica-architect to define permissions, session boundaries and replay tests before enabling enforcement.
