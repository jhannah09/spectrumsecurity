# Live deletion coverage, spam bans and ban diagnostics

Version 4.2.1 fixes an SDK compatibility bug in earlier builds. `GuildChannelManager.fetch` takes a channel ID as its first argument and options as its second. The old object-first call could produce `channel_id[NUMBER_TYPE_COERCE]: Value "[object Object]" is not snowflake`. The fix covers native AutoMod's alert lookup, queued security alerts, quarantine setup and recovery reference repair. Native AutoMod action metadata still uses the SDK's correct `metadata.channel` input.

Stop the old process, extract the update, and copy your private `.env` and any recovery keyring into the correct deployment location. Keep your existing MariaDB database. Run `npm ci`, `npm run migrate` and `npm start`; commands register automatically. Version 4.4 requires migrations 013–014 in addition to migrations 001–012. Keep the existing database; do not reinitialize it.

Retry `/automod setup profile:balanced mode:enforce confirm:true`. If a specific rule reports `review`, inspect `/automod status` and the actual Discord rule before changing it; uncertain operations are not blindly retried or adopted by name. Do not erase journals to dismiss an error.

## Detection is separate from confirmed containment

An open `nuke.actor-burst` incident means the actor threshold was reached. It does not prove a ban happened. With the default score, four channel creations can produce score 12 before a ban is attempted. Already-created channels do not disappear automatically, and additional in-flight Discord requests may complete before a ban is confirmed.

Use `/defense inspect id:<actor incident UUID>`. This version shows the last recorded ban refusal even when authorization failed before a ban action row was created. It also performs read-only current checks and reports:

- Whether Spectrum Security currently has Ban Members.
- Whether Spectrum Security's highest role is above the account's highest role.
- Whether the SDK currently considers that account bannable.
- Whether the account is a bot/user, the server owner, or Spectrum Security itself.

Current readiness does not prove an earlier ban was applied. A missing member may have left, been kicked or been banned. Confirm an `applied` ban action against Discord's ban list. A `running` or `review` action remains uncertain and must not be blindly repeated.

Give Spectrum Security Ban Members and place its role above the attacking account. Administrator does not overcome Discord's hierarchy, and Spectrum Security cannot automatically ban the owner or itself. The bot/user policy flag must also authorize that account type. Missing permissions or hierarchy cannot be bypassed by code.

Open incidents deduplicate repeated responses. New qualifying evidence can now reconsider a preflight-only refusal when no ban action was ever journaled: at least five seconds between claims, at most three per incident and twelve per guild in a rolling minute. No background timer retries bans. An existing planned/running/review/unknown action blocks this path. An applied action is historical proof, not a guarantee that the account remains banned: if it was unbanned and returned, a fresh post-ban attack must independently meet the threshold to create a successor incident. Changing permissions does not itself ban an account or release a hold. Resolve reviewed incidents and release verification only when the server is safe.

The developer tests use real SDK implementations with a stubbed transport and a disposable MariaDB instance. They do not establish the permissions, role order or API results of your live guild.

## Deleted channels or roles produce no response

With the default actor score of 10, two distinct channel deletions or two role deletions attributed to the same executor qualify. View Audit Log is needed as well as Ban Members and correct role order. This release listens to deletion lifecycle events and performs bounded exact-target audit fallback in addition to ordinary audit Gateway processing. `deletion_audit_degraded` indicates unresolved attribution, missing permission or a fetch failure; inspect the terminal and private security alerts. Deletions already completed are not automatically recreated by banning an attacker. Recovery remains an owner-reviewed operation.

An `applied` action was confirmed against Discord at execution time. If `/defense inspect` also reports the attacker as a current member, check the current ban list and who unbanned/re-added that account. A previous incident must never be presented as proof of a present ban.

## Select an actual spam ban

Run `/security spam-config enabled:true threshold:12 window:8 action:ban score_threshold:100 score_window:60 delete_messages:true`. Both the gate and spam monitoring must show active. Bots cannot be timed out by Discord; an ordinary-member timeout setting is not a bot-ban instruction. The explicit spam ban policy works for bots and eligible nonstaff users independently of the anti-nuke policy. Check the new `spam.message-rate` incident and ban journal. Preserve uncertain outcomes for review.

## Read the spam score

One distinct rate burst contributes up to 60 points. The default is score 100 with 60-second decay, so a single normal threshold burst does not ban or timeout. Use `score_threshold:100 score_window:60` for that default. Points decay as old messages age; the bot recomputes the score before enforcement. Duplicate and pre-membership messages cannot raise it. Score updates are recorded as `message_rate_score_updated`; the incident records score, threshold, decay settings and reasons. Metadata counters reset on a restart. Native Discord AutoMod rules are independent.

## Spam messages remain after an action

Check `/security spam-config`: cleanup must show ON. `/security spam-config delete_messages:true` enables it; the member action remains separately configured. View Channel, Read Message History and Manage Messages are required in each channel containing scored messages. Placing Spectrum Security above the attacker is necessary for bans, but message deletion has its own channel permission checks.

Cleanup only targets the exact messages that contributed to the triggered score. It starts after member enforcement and may finish later because Discord limits API requests. Counts distinguish deletion requests, messages already absent, skipped evidence, failures and unknown outcomes. Check private spam cleanup alerts and the durable job/result journal. Do not clear running/review jobs to force a blind retry.

## Automatic log channels are missing

Grant Manage Channels and restart, or as the actual owner run `/security logs-setup confirm:true`. `/security logs-status` lists managed channels. Setup does not require join-gate initialization. The bot discovers its joined guilds automatically.

Check `auto_log_setup_complete`, `auto_log_setup_needs_review` or `auto_log_setup_failed` in the terminal. Spectrum Security will reuse only persisted private channel IDs and will not overwrite public/changed channels or recreate an uncertain operation by name. Leave enough alert-route slots (twelve total; the ten default log channels use ten). Manage Channels creates channels; View Channel and Send Messages permit delivery. View Audit Log supplies ban/unban/moderation attribution. Administrator holders retain Discord's normal access to private channels.
