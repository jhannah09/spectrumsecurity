# Sentinel security platform

## Scope and stack

The [recon map](recon.md) and [feature inventory](features.csv) cover the release and backend additions. The owner dashboard now reads incidents and writes supported policy, incident-resolution and hold-release actions. Bot migrations 015–016 add verification references, snapshot automation and panic state. See [backend status and rollout requirements](backend.md). Run migrations before registering commands or enabling dashboard actions.

| Layer | Decision and reason |
|---|---|
| Workspace | npm workspaces and a root lockfile keep discord-sentinel-v4.8.1 in place. Its original lockfile and standalone deployment remain available. |
| Bot | Node 24.17+ and discord.js 14 retain the existing gateway, guild lock, recovery keyring and action journals. Audit, Heat, AutoMod reconciliation and snapshot workers run in the authoritative bot process. |
| Dashboard | apps/dashboard uses Next.js 16 App Router, TypeScript, server components and CSS. Server rendering keeps Discord and SQL credentials off the client. |
| Data | packages/db exposes typed, parameterized queries via mysql2. One MariaDB instance preserves existing migrations, JSON policies and encryption. |
| Authentication | Dedicated Discord OAuth authorization code flow with identify and guilds scopes. Ten-minute AES-GCM encrypted HttpOnly SameSite=Lax session, Secure on HTTPS. No refresh token stored. |
| Deployment | Run Next as a separate Node process behind TLS alongside the persistent bot. Private database network, separate DB accounts. No payments, email service, queue server or new mobile client. |

### Run the implemented slice

1. From the root run `npm ci`. Keep the original bot configuration in its own directory. Run bot migrations 001–016 before dashboard writes. Migrations 015–016 add automation baselines, verification support and panic state.
2. Copy [the environment example](../apps/dashboard/.env.example) to apps/dashboard/.env.local. Register the exact origin plus /callback in a separate Discord application. Use localhost for development and HTTPS in production. Generate DASHBOARD_KEY with `node -p "require('crypto').randomBytes(32).toString('hex')"`. Keep it independent of bot and backup keys.
3. Give the dashboard account least-privilege access to incident reads and the supported owner-checked policy, incident, recovery and verification-support writes. Point it at the same MariaDB schema as the bot. Use a private or TLS connection. Never provide a bot token to Next. Suppress OAuth query strings and cookies in proxy logs.
4. Run `npm run dashboard` or `npm run build` followed by `npm start -w @sentinel/dashboard`. Sign in and select an owned, initialized server. The view lists its latest 25 incident summaries. The Discord lookup currently covers the first 200 guilds. An empty list can also mean the bot has no defense_guilds row. Sign-out clears this browser's session. A previously copied cookie expires after ten minutes.

## Shared schema and authorization

[Shared extension SQL](schema.sql) follows the [existing migrations](../discord-sentinel-v4.8.1/migrations/). 21 existing tables including migration history plus five runtime tables give 26 total. Keep the existing schema authoritative. Rehearse on an isolated MariaDB copy, including repeated event keys, invalid timeouts and cross-guild foreign keys. MariaDB DDL can commit partially. Inspect each table before resuming. Roll back by disabling producers and draining workers, then revert the app while retaining the tables and journals.

| Table | Contract |
|---|---|
| sentinel_policies | Append a complete validated revision per guild and feature. Highest revision wins. Concurrent edits with the same expected revision yield one insert and one conflict. Author is the Discord owner. Off and observe modes prohibit sanctions. |
| sentinel_chain_steps | Ordered children of one chain revision. Validate the policy type, contiguous steps and increasing thresholds in a single transaction. Deleting an unused revision removes its steps. |
| sentinel_verification_cases | One expiring reference per guild, member and challenge generation. Guild configuration deletion cascades to support cases. |
| spectrum_automation | Owner opt-in, encrypted baseline pointer, capture time and revision. Recovery keys stay in the bot process. |
| spectrum_baselines | Retention index for rolling hourly and daily snapshots. Referenced recovery plans keep their snapshots. |
| spectrum_rollbacks | Idempotency and review state for a deleted object. Uncertain outcomes remain reviewable. |
| panic_states | Original channel send bits, owner, run ID and status for reversible panic mode. |
| sentinel_jobs | One durable operation per guild, kind, stable event hash and step. Keep only IDs, expected state, safe results and reasons in details. Retain referenced revisions. Use subject_id for a member, object or guild. |

MariaDB uses UUID strings, UTC connections, millisecond timestamps and ASCII Discord IDs to match legacy keys. Verification support belongs to guild_security and stores only an internal session generation. Authorize dashboard reads and writes against fresh Discord owner results and filter every query by the selected guild. Server actions validate origin and session, recheck guild ownership, validate values and compare policy revisions inside a transaction. The bot retains authority for Discord mutations and repeats owner, scope, role hierarchy and policy checks before acting. Discord support references do not confer permission.

## API by flow

20 distinct HTTP method and path pairs across two origins. Nine exist (six member, three dashboard). Eleven are planned. Logout is a separate live server action. Discord commands are listed in [recon](recon.md) and excluded from HTTP totals. G means /guilds/{guildId}. Shared operations appear once under their primary flow. Only use official Discord and Cloudflare APIs with Sentinel credentials.

### F01 · Gate setup and F06 · Heat settings

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| POST G/policies/{feature} | Append configuration and optional steps | owner | revision, mode, settings, steps | revision or 409 | F01, F06, F08–10 |

### F02 · Member verification and support

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| GET /healthz | Check process health | probe | none | health status | F02 live |
| GET / | Accept ticket or display challenge | member | ticket or browser cookie | redirect or page | F02 live |
| GET /verify | Same entry as member root | member | ticket or browser cookie | redirect or page | F02 live |
| GET /auth/discord | Begin member OAuth | ticket holder | ticket | Discord redirect | F02 live |
| GET /auth/discord/callback | Verify identity and membership | returning member | state and code | bound session or denial | F02 live |
| POST /api/verify | Validate challenge and attempt grant | bound member | browser session and challenge response | result or queued grant | F02 live |
| GET G/verification-cases | List active cases | owner | cursor or exact reference | redacted page | F02 P0 lookup and P1 queue |
| GET G/verification-cases/{id} | Read current outcome | owner | reference | stage and next action | F02 P1 |

### F03 · Incident review, F04 · Isolation and F07 · Bypass review

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| GET G/cases/{id} | Show scoped evidence | owner | case ID | redacted timeline | F03–04, F07 |
| POST G/cases/{id}/review | Resolve, release or cancel remaining steps | owner | expected state, action, reason | job ID | F03–04, F07, F10 |

### F05 · Recovery

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| POST G/backups | Capture encrypted baseline | owner | label | job ID | F05 |
| POST G/restores | Preview or approve a bounded plan | owner | snapshot, target IDs, plan digest for approval | plan or job ID | F05 |
| GET G/jobs/{id} | Report progress and mappings | owner | job ID | state and safe report | F05, F08–10 |

### F06–07 · Owner access

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| GET /login | Begin login | visitor | none | state cookie and redirect | F06–07 live |
| GET /callback | Match state and exchange code | returning browser | code, state | session and redirect or 403 | F06–07 live |
| GET / | Picker and overview | visitor or owner | optional guild | login or incident list | F03, F06–07 live |
| ACTION logout | Clear session | signed-in browser | same-origin form | sign-in view | F06–07 live |

### F08 · AutoMod

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| POST G/automod/sync | Compare or reconcile | owner | revision, dry run | diff or job ID | F08 |

### F09 · Webhooks

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| POST /webhooks/discord | Authenticate Discord app deliveries | Discord | signed raw bytes | PING response or 204 | F09 |
| POST G/webhooks/{id}/revoke | Disable compromised incoming webhook | owner | webhook ID, confirmation, reason | job ID | F09 |

### F10 · Punishment chains

| Method and path | Purpose | Caller | Input | Output | Flow |
|---|---|---|---|---|---|
| POST G/policies/{feature} | Shared F01 policy operation | owner | chain revision and steps | revision or conflict | F10 |

The first six F02 routes belong to the bot origin. All G routes belong to Next. Keep cookies separate. Use 403 for failed authority, 404 for inaccessible objects, 409 for stale state and 429 with Retry-After for throttling. No outgoing third-party webhook feed. Use the bot's existing Discord alert channels.

## Verification support contract

[Research](entrepreneur.md) informs priorities. The four historical issues provide weak evidence. Test these changes before making comparisons.

- S02–03, P0. Render server time and captcha_sessions.expires_ms to show remaining time with accessible warnings. On stalled widget load offer guidance. Keep cooldown, attempt budget and server expiry authoritative. For unknown or expired tickets without a bound identity show generic restart help only.
- For a known, membership-bound failure, lock the current captcha_sessions row, compare session_id and membership_ms, then upsert one case for that session. Generate the public ID with crypto.randomUUID(). Never expose session_id, ticket, token, raw error or detection thresholds. Return a reference only after commit. Diagnostic storage failure must leave verification decisions unchanged.
- P0 lookup and P1 queue use the authenticated owner data layer. Grant Next column-limited SELECT only when shipped. Require current guild ownership, filter guild_id and expires_at on every query, and page by (created_at,id) within one status. References confer no permission. Use private no-store responses and redact paths and queries in logs.
- S10, P1. Keep retry authority in repairGrants. Only retry a granting session after fresh membership, role, quarantine and hold checks. Reissue or departure supersedes stale cases. Match guild, member, membership and session on completion. Never let an old retry update a new case. Show resolved or superseded outcomes separately. No manual grant endpoint.
- src/index.js already reconciles grants, raids, defense, quarantine and spam cleanup every 30 seconds, prunes counters every minute and cleans sessions and defense every six hours. Extend that cleanup with bounded expiry deletes. Proposed case lifetime is 24 hours from creation without renewal. Hide expired cases immediately. Remove guild and member records on authorized erasure.
- S02–03, P1. Distinguish timed raid pauses from personal cooldowns and indefinite defense review. Display a next check only when known. S06 combines recovery results with outstanding incident blockers. The owner still invokes /defense release explicitly.
- S09, P1 discovery. Mock totals for one and multiple guilds, renewal and downgrade effects with clearly labeled examples. Use integer minor units and currency codes. No checkout, entitlements or pricing commitments.


## Automation contracts

### F05 · Automated backups and rollback

Use the existing encrypted recovery_snapshots, recovery_restore_plans, recovery_restore_actions and recovery_restore_mappings. Capture every 30 minutes plus a debounced capture 60 seconds after legitimate configuration changes. Keep the last known good snapshot pinned throughout an incident. Never promote a post-deletion snapshot while attribution is unresolved. Apply retention daily, keeping 48 hourly and 14 daily baselines plus all referenced snapshots. Bound payloads below MEDIUMBLOB capacity and verify authenticated decryption before planning.

Correlate ChannelDelete and GuildRoleDelete with exact audit targets and confirmed destructive incidents. Ignore authorized changes and the bot's journaled operations. Deduplicate by original object ID and deletion event. Use prepareRecovery in src/recovery/service.js for preflight. A future opt-in automation path must restrict its plan to confirmed missing objects and validated dependencies. Require a fresh safety snapshot, matching guild, current owner opt-in, valid key, unchanged preconditions and hierarchy. Require owner review for ambiguous attribution, dangerous permissions, missing parent mappings, managed roles, stale evidence or any widening of access. Retain the existing manual owner checks.

Restore permitted roles first, then categories, children and verified overwrites. Create channels with restrictive initial visibility. Record old-to-new IDs before repairing references. Never adopt by name. Reconcile uncertain creates with audit evidence before retries. Recreated objects receive new IDs. Messages, historical membership assignments and integration-managed objects are outside automatic recovery.

### F08 · Native AutoMod reconciliation

Persist desired profile and enforcement mode in policy settings. On changes, AutoModerationRuleCreate/Update/Delete and a 15-minute sweep, fetch Discord rules and compare canonicalAutomodRule with managed_automod_rules and buildAutomodPlan in src/discord/automod.js. Enable the AutoModerationConfiguration intent and check Manage Guild. Use configureAutomod only after the same drift checks used by the command. A matching definition is a no-op. Recreate a confirmed missing owned slot only under explicit sync policy. Preserve unrelated rules and send unexpected edits, quota conflicts and uncertain creates to review. Suppress feedback from known bot edits. Keep native filters independent of Heat.

### F09 · Signed webhooks and credential revocation

For [Discord webhook events](https://docs.discord.com/developers/events/webhook-events), cap the body at 256 KiB and verify X-Signature-Ed25519 over X-Signature-Timestamp concatenated with unmodified bytes using the application's public key. Reject missing, malformed, invalid or stale signatures before JSON parsing. Allow five minutes of clock skew. Verify application ID and server scope. Answer authenticated PING with 204. Persist a deduplicated event before acknowledging supported deliveries within three seconds. Ignore unsupported types. Never accept a signed event alone as authority to revoke a token.

[Incoming channel webhooks](https://docs.discord.com/developers/resources/webhook) use bearer URLs. Their gateway messages have no such Ed25519 signature. On a confirmed leak, look up the registered webhook by ID using bot authorization, verify guild and channel ownership, require owner confirmation or an explicit preapproved policy, then delete that exact incoming webhook with Manage Webhooks. Confirm absence and journal only the ID. Deletion invalidates the old URL and interrupts senders. Create a replacement only on request and distribute its new URL through a secrets manager. Never fetch a pasted URL or log credentials. Bot token reset remains a Developer Portal operation. OAuth grant revocation uses Discord's separate token revocation endpoint. No outbound third-party webhook is required.

### F10 · Custom punishment chains

One policy per guild contains a trigger, strike window, exemptions and reset interval. Example for verified spam within 30 minutes follows.

| Strike | Step | Guard |
|---|---|---|
| 1 | Warn | Record delivery outcome |
| 2 | Timeout for 10 minutes | Preserve stronger existing restrictions |
| 3 | Quarantine | Require configured isolation roles and a restorable case |
| 4 | Ban | Require fresh owner approval before execution |

Allow one to eight steps with optional delays. Kick and ban must be terminal. Count distinct corroborated violations per membership, never raw duplicate events. Under the guild lock, select only the next eligible step, record the policy revision and prevent overlapping legacy spam sanctions. Recheck membership_ms, exemptions, bot authority and unresolved evidence at execution. Cancel stale work on rejoin, release, policy replacement or reset. Stop on failed prerequisites. Observe mode records the proposed outcome only. Bound adaptive Heat inputs and replay quiet and busy channel samples before enforcement.

## Operational risks

- Poll due jobs every five seconds. Claim queued rows with a conditional update, commit before calling Discord and journal results. Reconcile abandoned running jobs every minute. Ambiguous external outcomes enter review. Follow Discord retry_after and bucket limits with bounded retries.
- Keep UTC across DST changes. Poll job status only while visible. Offline browsers must refresh before writes. No offline mutation queue or cross-guild search.
- Purge expired event metadata daily after the configured retention period. For guild removal, cancel pending work, resolve retention holds, remove dependent records before restricted parents and expire encrypted backups. Keep raw message content, tokens and OAuth codes out of audit logs.
- Exercise duplicate deletes, access-widening overwrites, altered native rules, replayed signatures, concurrent strikes, ownership transfer and cross-guild requests before enabling writes.

## Build order

| Milestone | Screens | Tables | Routes and exit test |
|---|---|---|---|
| 1 · Owner read path | S07–08 | defense_guilds, defense_incidents | /login, /callback, /. Verify authenticated reads and denial after ownership transfer in a test guild. |
| 2 · Must-have case and gate controls | S01–05, S09–10 | guild_security, defense_actions, quarantined_members, sentinel_policies, sentinel_jobs | Policies, case detail and review. Exercise bypass detection and attributed quarantine. |
| 3 · Must-have Heat and chains | S08–10 | defense_events, sentinel_chain_steps, sentinel_jobs | Policies and job reports. Replay repeated messages, links, mentions and adaptive activity in observe mode. |
| 4 · Recovery and integrations | S06, S08–10 | recovery tables, managed_automod_rules, sentinel_jobs | Backups, restores, sync, signed deliveries and revocation. Drill rollback and drift on disposable objects. |
| 5 · Backend integration | S02–10 | shared guild policy, verification cases, automation baselines, panic states, incident and recovery records | Apply migrations 015–016, configure the same MariaDB database for bot and dashboard, register the new slash shortcuts, and verify feature flags in a test guild. See [backend checklist](backend.md). |
| 6 · P0 verification support | S02–03, S08 | captcha_sessions, sentinel_verification_cases | /verify, /api/verify and exact case lookup. Test blocked scripts, expiry and concurrent failures. |
| 7 · P1 queue and hold guidance | S02–03, S06, S08, S10 | cases, raid_states, defense_incidents, recovery_restore_actions | Case list and detail, /verify, /recovery report and /defense status. Test rejoin, overlapping holds and incomplete restores. |
| 8 · P1 pricing discovery | S09 | none | Local prototype only. Test whether owners can predict the next charge and retained protection. |

Steps 6–8 track the research backlog. Start step 6 immediately after the owner read path. It has no dependency on enforcement writes. No could-have features are currently scheduled.

Next use /replica-design for S02–03 failure states and S08–10 owner review.
