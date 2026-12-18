# Spectrum Security backend status

## Implemented

- Discord.js v14 bot, MariaDB migrations and the Next.js dashboard use the same schema. The dashboard gets fresh owned guild IDs from Discord, validates the submitted origin and session, checks guild membership again in the data layer, then writes in a transaction under the same per-guild MariaDB advisory lock used by the bot. Policy writes use a version check. Run `npm run migrate` from `discord-sentinel-v4.8.1` before enabling the dashboard writes.
- Discord audit-log processing covers bans, kick audit lookups, channel and role create/update/delete, webhook changes, integrations and bot joins. Audit entries are normalized and attributed before the existing incident engine evaluates them. Deletion events are correlated against exact audit targets with bounded retries and uncertain outcomes sent to review.
- Optional Redis sorted-set sliding windows use one atomic Lua operation for actor and guild counts. `REDIS_URL` enables them. Without Redis, durable MariaDB detection remains active. Discord event delivery, audit-log visibility and REST latency are external, so a sub-second response is not guaranteed.
- Existing quarantine snapshots and journals now support more than 25 removable roles, up to the bounded journal limit. Rejoin and unauthorized role changes reapply isolation. Protected quarantine-role permission changes alert owners.
- Owner-confirmed `/panic start|end` records each channel's previous send permissions and restores only when all panic denies are still present. Partial work remains in `review` and can be released for owner review.
- Opt-in encrypted guild snapshots run every 30 minutes and after a quiet period following structural changes. Automatic rollback requires recovery keys, enforce mode, an open attributed actor-burst incident, a fresh known-good snapshot and one safe missing channel or zero-permission role. Widening access, dependencies, stale evidence and ambiguous outcomes remain for owner review.
- Join verification now includes a visible expiry deadline, stalled Turnstile guidance and expiring random references for failed challenges. The dashboard can list references for current server owners. Existing idempotent grant repair handles queued grants.
- Heat signals combine channel traffic baselines, message size, lines, emoji, attachments, mentions, repeat hashes, links and separate webhook identities. Raw message content is never persisted. `HEAT_CONTENT=true` requests Discord's privileged Message Content intent for content-based signals. With it disabled, metadata and attachment signals remain available. Heat generates alerts; timeout enforcement remains in the existing spam policy path.
- Security alerts use embeds when the bot has Embed Links permission, with text fallback. Existing `/security`, `/defense`, `/automod` and `/recovery` commands remain registered. Shortcuts add `/setup`, `/panic`, `/quarantine`, `/unquarantine`, `/whitelist` and `/logs`.
- Dashboard policy edits, incident resolution and eligible hold release are owner-authenticated, origin-checked, revision-checked and journaled. Resolving an incident does not release a hold. Member unquarantine remains a separate bot command.

## Configuration and rollout

- Configure the bot's existing `MYSQL_*` variables and the dashboard's `DASHBOARD_DATABASE_URL` to reach the same MariaDB database. Use separate least-privilege accounts with access to the same required tables. Network access should remain private.
- Configure `REDIS_URL` for atomic fast counters. Redis failure logs a warning and leaves MariaDB incident processing active.
- Generate and configure the existing recovery keyring before setting `RECOVERY_ENABLED=true`. Keep `RECOVERY_ENABLED=false` until restoring a test guild has been reviewed.
- Request Discord's Message Content privileged intent only when content-based Heat signals are enabled. The bot also needs View Audit Log, Manage Roles, Manage Channels, and the configured alert-channel permissions for the matching functions.
- Run the existing deployment's interaction sync after installing migrations. The bot registers commands per guild through the existing command synchronization worker.

## Security checklist

- [x] Secrets remain in environment files and the existing ignore rules.
- [x] Dashboard writes recheck origin, session, current guild ownership, policy revision and allowed action. SQL values are parameterized.
- [x] Bot mutations use current guild ownership, guild locks, durable journals and explicit confirmations where required.
- [x] Discord audit ambiguity, API failure, stale state and partial rollback preserve review state.
- [x] Recovery snapshots remain encrypted with the existing authenticated format and owner keyring.
- [x] Redis counters use atomic scripts, bounded sorted sets, expiration and guild hash slots.
- [ ] Deploy and production test the new migrations, Redis connection, recovery keyring and Discord application intents.
- [ ] Dashboard case queue is read-only for verification references. It does not provide a manual retry action.
- [ ] The dashboard cannot independently confirm the bot's recovery keyring is present. It displays a missing-baseline message.
- [ ] A single deletion without a qualifying enforce-mode actor incident does not trigger automatic restore.
- [ ] Panic lockdown applies @everyone channel overwrites. Explicit member or role allow overwrites may still permit posting.
- [ ] User-requested “sub-second” response depends on Discord audit/event delivery and network conditions.

## Planned separately

Pricing and downgrade preview remains research only. No payment processor, customer data, or pricing promises were added.
