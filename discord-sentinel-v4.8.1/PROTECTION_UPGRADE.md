# Attacking-account protection and live testing

This release adds bans for confirmed attacking bot accounts and an owner option for attacking user accounts, including automated user accounts. It detects behavior and attribution; it does not claim to recognize a hidden Discord “selfbot” flag. Simulation and drill commands are not included. Existing quarantine, verification-role selection and Phase 4 recovery remain available; Phase 5 is excluded.

## Upgrade and enable

Stop the old process, retain its database/private environment backup, then run `npm ci`, `npm run migrate`, `npm run check` and `npm test` before starting this build. Manual registration is optional with `npm run register`. Commands also register automatically. Migration **010** adds the ban journal, **011** adds the spam ban action, and **012** adds score/decay settings, and **013** adds the cleanup setting and job journal. Do not run the old binary against the upgraded database.

Give Spectrum Security **View Audit Log** and **Ban Members**, plus its existing gate/containment permissions. Its highest role must be above every account it needs to contain, including the attacking bot's role. Administrator does not overcome role hierarchy. Configure the join gate and a private defense alert destination first.

As the actual server owner:

```text
/defense settings ban_bots:true ban_users:true
/defense status
/defense mode value:enforce confirm:true
```

`ban_bots` controls Discord bot accounts. `ban_users` controls attributed user-account attacks and defaults **false**; enable it to permit banning automated user accounts. This opt-in can also ban a human who performs the same qualifying actions. New policies start in observe mode; existing enforce-mode policies inherit `ban_bots:true` when upgraded. Neither setting grants Spectrum Security permission to ban the owner or itself.

Message-rate protection also requires the join gate and spam monitoring to be enabled. The existing `/security spam-config` sets the rate threshold/window. Its `log` and ordinary-member `timeout` actions are separate from attributed attacker bans. The explicit `ban` action authorizes a ban after the configured decaying score threshold is met for bot accounts and eligible nonstaff users, independent of the anti-nuke mode and `ban_users` flag. Human moderators/administrators remain exempt from this spam-only action; attacking bot accounts receive no staff-role exemption. Owner and Spectrum Security are always excluded. Fresh checks, the durable ban journal and hierarchy still apply. Select it explicitly with `/security spam-config enabled:true threshold:12 window:8 action:ban score_threshold:100 score_window:60 delete_messages:true`. Both the gate and spam monitoring must be enabled. Message Content intent is not required to count messages.

## Spam scoring

Both ordinary-member log/timeout handling and explicit bot/user spam bans use the shared decaying spam score. One distinct rate burst adds up to **60 points**. The default action threshold is **100**, with linear decay over **60 seconds**, rounded up to integer points. A burst is a separate group of **12 messages within 8 seconds** by default; duplicate IDs cannot join multiple groups. A second recent burst can cross the action threshold. Delayed bursts can decay below it. This is separate from the anti-nuke actor score of 10.

The owner can tune `score_threshold` (60–600) and `score_window` (10–120 seconds). Inspect `/security spam-config` before changing these. Higher action scores require more evidence. Scores reset on a membership or numeric score-policy change. Counters are process-local and reset after a restart; durable score/incident/action evidence remains available in the database. No message content is required or retained by this detector.

Before a ban, the helper recomputes the current score from disjoint canonical message IDs and fresh policy, then checks current membership, account type, permissions and hierarchy. It does not trust a caller-supplied score. A new fresh cohort can replace a preflight-only spam incident only if no ban intent exists, after a five-second cooldown and within actor/guild response budgets. Any uncertain ban intent remains a barrier.

## Delete the scored spam messages

`/security spam-config delete_messages:true` enables cleanup independently of the member action. Migration 013 defaults it on, so a `log` member action can still remove spam when cleanup is enabled. Set `delete_messages:false` for pure logging or sanctions without message cleanup. This setting does not change native AutoMod rules.

When the score qualifies, Spectrum Security retains metadata evidence and the original channel ID for every scored message. The ban/timeout runs first; background cleanup then fetches only those exact IDs, checks their authors and channels, and deletes eligible messages in bounded batches. Other messages from the same person and unrelated channel history are preserved. No raw message content is used or saved by this feature.

Grant **View Channel**, **Read Message History** and **Manage Messages** in each affected channel. Missing permissions, removed channels, vanished messages, changed owners/memberships and uncertain requests produce explicit receipts. A failed cleanup does not undo or suppress the member action. Review cleanup result counts in private spam alerts and the durable `spam_cleanup_jobs`/security-event journal.

## What the default actor rules recognize

With a fresh 60-second detection window, actor score **10** (owner-trusted accounts use `trustedNukeScore`, see below), and only the listed activity from one confirmed executor:

| Activity | Contribution | Example reaching the default actor threshold |
|---|---|---|
| Rapid channel deletion | 5 per distinct audit entry | 2 deletions |
| Rapid role deletion | 5 per distinct audit entry | 2 deletions |
| Rapid channel creation | 3 per distinct audit entry | 4 creations |
| Member banning | 3 per distinct audit entry | 4 bans |
| Member kicking | 2 per distinct audit entry | 5 kicks |
| Dangerous permission grant | 6 per distinct audit entry | 2 grants |
| Role creation (4.5) | 1 per distinct audit entry | 10 creations |
| Webhook deletion (4.5) | 2 per distinct audit entry | 5 deletions |
| Guild setting update (4.5) | 1 per distinct audit entry | 10 updates |
| Member prune (4.5) | 6 per distinct audit entry | 2 prunes, or a prune plus a channel deletion (11) |
| Emoji or sticker deletion (4.5) | 1 per distinct audit entry | 10 deletions |
| Message spam | 6 per qualifying, disjoint message burst | 2 bursts; each requires at least 10 distinct messages or the higher configured threshold |

The two-burst spam example applies to anti-nuke scoring under `log`/`timeout`; explicit spam `ban` uses the configured decaying spam score.

Kinds can combine in one actor's score. Audit findings require at least two distinct attributed entries/signals. Guild-wide evidence can hold verification without naming an attacker. Duplicate entries/messages do not inflate the score, another executor's actions do not become this account's evidence, and an account's age alone does not authorize a ban.

Deletion lifecycle events also request bounded audit-log fallback. Exact target/action/guild/time matching is required; missing attribution is reported rather than guessed. Duplicate Gateway/fetched entries share the same persistent audit ID.

These are decision examples, not a promise to stop damage at an exact count. Event delivery, API permissions, role hierarchy, configured thresholds and Discord rate limits affect the response. An attacking bot may complete additional actions before its ban is confirmed. Webhook message spam requires separate webhook investigation; removing or banning an account does not revoke existing webhook credentials.

## Verify on a disposable server

Use a server whose channels and members can be discarded, retain a recovery snapshot, and place Spectrum Security above the account being tested. Configure a private alert channel and review observe-mode results before enabling enforcement. Use a separate test actor; the owner and Spectrum Security's own identity are deliberately excluded from automatic bans.

Run your authorized test against that server and inspect `/defense incidents`, then `/defense inspect id:<incident UUID>`. The report includes ban action IDs/states alongside role actions. A successful ban has an `applied` journal state and a confirming Discord ban lookup. Check the actual server ban list as well. `review` means the result needs owner inspection, not a confirmed failure or permission to repeat the request.

Observe mode records findings without banning. Enforce mode commits a hold and incident before attempting the ban; the ban request preserves message history; independently enabled cleanup removes only scored spam. If no ban is confirmed, the existing role/quarantine containment remains available. There is no automatic unban, role restoration or release of unrelated holds. A preflight-only refusal with no ban intent can be reconsidered when new evidence still meets the threshold, subject to a five-second cooldown and per-minute budgets. A journaled running/review outcome is not retried. After a confirmed prior ban, a new qualifying attack must independently meet the threshold using only post-ban evidence to create another incident.

After the account and server are safe, resolve the incident with `/defense resolve id:<incident UUID>` and explicitly release the defense hold with `/defense release confirm:true`. Raid and recovery holds are separate. Review any restored privileges or manually unbanned account before allowing it to return.

The included tests do not replace this live exercise. This delivery was not connected to your Discord account/server, and no actual raid/nuke test was run by the developer session. See [VALIDATION.md](VALIDATION.md) for the automated/database checks and [SECURITY.md](SECURITY.md) for limits.

## Trusted accounts (4.5)

Legitimate automation can look like an attack: a ticket bot that closes two tickets within a minute deletes two channels (score 10, the default actor threshold), and a role-management bot can create several roles at once. Without a trusted list, enforce mode treats that executor like any other account and, with `banAttackingBots` on, may ban the bot.

1. Run observe mode first and read `/defense incidents` for accounts that trip legitimately.
2. For each account **you control**, run `/defense trust action:add user:@Account confirm:true`. Use `/defense trust action:list` to review and `action:remove` to withdraw trust. At most 25 accounts; Spectrum Security's own identity and the server owner are refused.
3. A trusted account's actor threshold becomes `trustedNukeScore` (default 100; `/defense settings trusted_score`, 10–10000, never lower than `actor_score`). Twenty channel deletions by a trusted bot are still an attack.
4. A trusted account's actions are excluded from the guild-wide aggregate. A compromised trusted account therefore has a larger blind spot below its raised threshold; trust as few accounts as possible and keep their credentials protected.
5. Before banning, Spectrum Security re-reads the list and refuses a ban when a trusted account's recorded score is below its raised threshold. Trust changes do not undo an incident or role removal that already happened; resolve and `/defense restore` as usual.

Added signals and weights: role creation 1, webhook deletion 2, emoji deletion 1, sticker deletion 1, guild setting update 1, member prune 6. Not yet scored: mass timeouts, channel/role edits, thread deletion and invite creation.

## Hardening audit (4.6)

Run `/defense audit` before `/defense mode enforce`. Containment removes dangerous roles from an attacker, and Discord only lets Spectrum Security do that for accounts below its top role and for roles it can edit. The audit finds the accounts and settings that would make that fail:

- **`@everyone` holds a permission that can destroy or seize the server** (Administrator, Manage Server, Manage Roles, Manage Channels, Manage Webhooks, Ban Members, Kick Members). Spectrum Security refuses role-removal containment entirely in this state, because removing roles would not remove the permission. Remove it from `@everyone` and grant it through a staff role. Mention @everyone and Timeout Members on `@everyone` do not block containment (4.7); the audit reports them as medium because raiders use them.
- **Accounts at or above Spectrum Security's top role**, or that get dangerous permissions only through an integration (managed) role, cannot be contained. Move Spectrum Security's role as high as you are comfortable with while keeping the accounts you fully trust above it deliberately, or accept that a compromise of those accounts is not containable.
- **Other bots with Administrator** are a leaked-token away from a full nuke.
- **2FA for moderator actions** can only be enabled by the owner in the server's safety settings.

A clean audit means these checks found nothing. It does not show that detection or recovery works; test those on a disposable server.

## Running anti-nuke without verification (4.7)

Set `VERIFICATION_ENABLED=false` (start from `.env.anti-nuke.example`) to run audit-log anti-nuke, trusted accounts, `/defense audit`, recovery snapshots and log channels without a web server, Discord OAuth secret, Turnstile keys or public URL. The default is `true` and changes nothing for existing installs.

- **Inactive in this mode: raid detection, member spam scoring, bot-message spam scoring and quarantine.** They read the server's security record, which only `/security init` creates, and `/security init` is disabled here. They answer "disabled" instead of failing. Use `VERIFICATION_ENABLED=true` if you need them. Separating them from the gate needs a database migration and is listed in `ROADMAP.md`.
- Not available in this mode: the join gate, `/verify`, `/security init` and `/security protect`. They refuse with an explanation.
- A gate left enabled in the database is ignored, so new members are never given an Unverified role they could not clear.
- `/defense mode enforce` does not require a gate, but still requires a private alert channel and the bot permissions.
- Switching back to `true` re-enables the gate for servers that had it enabled; review it before restarting.
- The bot token and database settings are always required.

## Replay benchmark (4.7)

`npm run bench:detection` replays 18 scripted scenarios through the real detection rules with the default policy. At 4.7 the fast wipe, ban, kick, flood, prune-then-wipe and privilege scenarios name the attacker after 2 to 5 of its actions, a role-creation flood after 10, and a six-account coordinated attack raises a guild finding at the fifth event without naming anyone. It also records what is falsely flagged: a trusted ticket bot is not, an untrusted one is, and so is a moderator kicking 5 members in a minute. One destructive action every 61 seconds or slower evades the 60-second window. These numbers describe the rules only; they say nothing about Discord delay, rate limits, hierarchy or containment time.

## Setup checklist (4.8)

`/defense setup` is read-only and available to anyone with Manage Server. It reports, in order: role-level permission findings, whether a private alert channel is set, recovery snapshot readiness (none, fresh, or older than 14 days), what observe mode recorded in the last 7 days, accounts that repeatedly triggered incidents (advice only; nothing is trusted automatically), the username filter, whether the join gate that raid detection, spam scoring and quarantine need is enabled, and enforce mode. It ends with one **Next** action. It checks roles but not individual members; run `/defense audit` for that.

## Username filter (4.8)

Off by default. `/defense namefilter action:mode mode:alert|quarantine confirm:true` turns it on; `action:add kind:strict|wildcard pattern:... confirm:true` adds patterns (up to 50); `action:test pattern:<name>` previews a name; `action:list` shows the filter.

- **strict** matches whole words, or the whole name once separators are removed: `admin` matches `Admin Support`, `a.d.m.i.n` and `Admin!`, but not `Administrator`.
- **wildcard** matches inside the name once separators are removed: `scam` matches `FreeSc4m99`. It needs at least 3 letters or digits and is the source of false positives.
- Names (username, display name, nickname) are cleaned before comparing: case, full-width and compatibility forms, accents and zalgo, zero-width and bidi characters, separators, common leetspeak (`0 1 3 4 5 7 @ $ ! |`) and a small Cyrillic/Greek lookalike table. Symbols are read both as separators and as letters, so `Free Nitro!` keeps its word boundary and `$cam` still reads as `scam`.
- `alert` records a `username_filter_match` event and alerts staff in the join alert channels (or the defense alert channel). `quarantine` also uses the existing journaled quarantine; if quarantine is not configured or fails, the member is only alerted and the alert says why. Quarantine needs `/security quarantine-setup`, which needs the join gate record, so it is unavailable with `VERIFICATION_ENABLED=false`.
- The owner and Spectrum Security itself are never matched. The alert never repeats the member's raw name.
- Preview real member names with `action:test` before using quarantine mode with wildcards.

## Troubleshooting: "Recovery key configuration is invalid" (4.8.1)

This only happens when `RECOVERY_ENABLED=true`. The message now ends with the reason. To run without recovery, set `RECOVERY_ENABLED=false` (the default). To use recovery, configure **exactly one** key source.

| Reason shown | Fix |
|---|---|
| neither `RECOVERY_KEYS_JSON` nor `RECOVERY_KEY_FILE` is set | Create a key (below) and set one of them. |
| both are set | Clear one. An empty value counts as unset. |
| no file exists at the `RECOVERY_KEY_FILE` path | Use the full path the process can see, for example `/home/container/.recovery-keys.json` on a panel. |
| the key file can be read by other users | Set the file's permissions to 600 (owner read and write only). Group- or world-readable key files are refused on purpose. |
| symbolic link, not a regular file, empty, over 64 KiB, not UTF-8 | Replace it with a plain file of the right size and encoding. |
| not valid JSON, or the wrong structure | The file must be exactly `{"activeKeyId":"v1","keys":{"v1":"<base64 of 32 random bytes>"}}`. |
| a key is not base64 of exactly 32 bytes, or `activeKeyId` names no key | Regenerate the key rather than editing it by hand. |

Create a key with `npm run recovery:keygen` (writes `.recovery-keys.json` with owner-only permissions, never overwrites an existing file and never prints the key). Without a shell, generate the line on another machine with `node -e "console.log(JSON.stringify({activeKeyId:'v1',keys:{v1:require('crypto').randomBytes(32).toString('base64')}}))"` and use it as `RECOVERY_KEYS_JSON`. Keep a protected copy: if the key is lost, existing snapshots cannot be read.
