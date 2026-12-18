# Phase 4 — configuration recovery and selective rollback

This release builds the **Recovery phase from the original roadmap**. It adds encrypted configuration snapshots, inspectable restore plans, persistent old-to-new object mappings, incident timelines, and selective rollback. **Phase 5 is intentionally excluded:** there is no administrative dashboard, multi-server control plane, or policy-simulation interface.

Read `VALIDATION.md` for tests actually performed. Code being present does not establish live Discord recovery latency or prove every guild feature combination. Exercise the workflow on a disposable server before using it on a community.

## What a snapshot contains

A snapshot records the current guild's name and supported safety/notification/AFK/system-channel settings; role definitions; category, text, voice, announcement, stage, forum, and media channel configuration; parent references; and permission overwrites. Forum/media metadata includes supported tags and default reaction/layout/thread settings. Reads are fresh REST requests, but Discord does not offer an atomic server snapshot: configuration can change between requests.

Each snapshot has a version, guild ID, creator ID, capture time, exclusions, and warnings. Validation rejects malformed structure, foreign guild data, duplicate IDs, missing role/parent references, unsafe object shapes, unsupported versions, and resource-limit violations. Managed roles and `@everyone` are captured as references but are never recreated or edited by recovery.

The following are not reconstructed:

- Message history, forum posts, threads and their content/tag references.
- Member records, member role assignments, invites, or ban state.
- Webhook credentials, integrations, native AutoMod rules, or other bots' configuration.
- Emoji, sticker, icon, or banner asset bytes. A captured custom emoji ID is not an asset backup.
- Original IDs of deleted objects, exact role/channel positions, or the original privilege hierarchy. Positions are advisory and require owner review after reconstruction.

There is no deletion API in the recovery executor. An object that exists now but was absent from a snapshot is not silently deleted. A restore is bounded reconstruction/field rollback, not a byte-for-byte clone of an entire Discord server.

## Enable recovery and protect the keyring

Recovery is opt-in. Generate a new private keyring locally:

```sh
npm run recovery:keygen -- --out .recovery-keys.json
```

The generator writes a new key file rather than logging keys or overwriting an existing file. Keep it outside shared archives and source control. Configure the private deployment environment:

```dotenv
RECOVERY_ENABLED=true
RECOVERY_KEY_FILE=/absolute/private/path/.recovery-keys.json
```

On Windows, use an appropriate absolute path such as `C:/private/sentinel/.recovery-keys.json` and protect its ACL. On POSIX systems the key file must be a regular, non-symlink file without group/world permissions; `0600` or `0400` is accepted. If Docker is used, mount the file read-only, make it readable by the container's nonroot user, and use its container path. A default world-readable Docker secret file will not pass this check.

As an alternative, configure **only** `RECOVERY_KEYS_JSON` with a secret-managed JSON keyring:

```json
{"activeKeyId":"v1","keys":{"v1":"<canonical base64 of a random 32-byte key>"}}
```

Do not configure both sources. Placeholders are not usable keys. The keyring is separate from the database and is never included in a snapshot export. Snapshots and plans use AES-256-GCM authenticated encryption, fresh nonces, authenticated guild/purpose/object context and fingerprints, and bounded compression/decompression. Metadata such as key IDs and guild/object IDs is not secret; labels should not contain credentials.

The envelope is authenticated, not independently signed by an external authority. Changing encrypted snapshots, approved plan contents, applied-action receipts or mappings without the key fails authentication. Plaintext listing labels and operational state are not an independently signed audit trail. Replaying an entire valid historical database state cannot be detected without an independent external checkpoint. A host or operator holding the key can create valid envelopes, so this does not defend a fully compromised key holder.

For key rotation, add a new uniquely named key, make its ID active, and retain previous key IDs while any stored/exported snapshot or plan still needs them. Never reuse an old key ID for a different secret. Losing the required old key makes its encrypted data unrecoverable. Protect an independent backup of the keyring and test restoration of an exported snapshot before relying on it.

## Owner workflow

All `/recovery` commands require the **actual, freshly checked server owner**. Manage Server or Administrator alone is not recovery authority. Commands and stored object lookups remain scoped to the current guild; imports and restores cannot transfer authority to another guild.

1. Run `/recovery snapshot` before a risky administration change or after establishing a trusted baseline. An optional label should describe the configuration, not contain secrets.
2. Use `/recovery list` and `/recovery export` to save an encrypted copy. Download and retain it in an access-controlled location outside the bot/database host. Export is not an automatic off-site backup or a verified backup until it has been downloaded and tested. Discord attachment limits still apply.
3. If needed, `/recovery import` accepts an encrypted export for this guild. Authentication, context binding, schema validation, and quotas apply before storage; an attachment or filename alone conveys no trust.
4. Build a dry-run plan with `/recovery plan`. A fresh safety-baseline snapshot is created before planning. Review the plan's action IDs, dependencies, warnings and blocked/skipped states using `/recovery inspect` and `/recovery report`.
5. Execute an owner-approved bounded batch with `/recovery execute ... confirm:true`. The batch limit is at most ten actions. Repeat only after checking the previous report and any conflicts or uncertain outcomes.
6. If a REST request's outcome is unknown, review Discord and use the explicit reconciliation path. Do not guess from a matching object name or repeatedly create replacements. If proceeding is no longer appropriate, cancel the plan; cancellation does not undo changes already confirmed.
7. After recovery, review gate roles, private channels, mappings, and any references requiring manual repair. Resolve incidents and release defense/raid holds separately when the server and affected accounts are safe.

## Planning modes and risk approvals

`mode:missing` preserves existing objects and plans creation of missing selected objects. It is the default. `mode:rollback` can modify existing configuration, but requires an explicit comma-separated selection of snapshot object IDs. A guild-settings rollback uses the guild ID as the selected ID. Selection is bounded to fifty unique IDs.

`scope:all`, `roles`, `channels`, or `settings` narrows what can be selected. A channel depends on its parent category and role overwrite targets; dependent objects must already have valid mappings or be included as eligible creates. Missing, blocked or changed dependencies are reported and do not become guessed mappings. Names are display metadata, never object identity.

Three approvals are false by default:

| Approval | What must be reviewed |
|---|---|
| `allow_privileged` | Added dangerous role permissions or risky channel overwrite changes. An existing role rollback can affect members who currently hold it. Recreating a role does not assign that role to members. |
| `allow_members` | Member-specific channel overwrites. Recovery blocks the relevant operation by default rather than silently discarding personal privacy denies or grants. |
| `allow_downgrade` | Guild verification/content-filter settings that would be lowered. Explicit approval does not bypass Discord permissions or plan drift checks. |

A snapshot can faithfully contain an unsafe old configuration. Encryption proves integrity under the key, not that restoring that configuration is appropriate. Read the plan and choose approvals deliberately.

Current membership controls also constrain recovery. Dry runs retain enabled Unverified and Quarantined isolation overwrites when restoring channels from snapshots taken before those roles existed. The designated verification channel keeps its Unverified exception. The quarantine information channel is blocked from historical replay: use `/security quarantine-setup confirm:true` to rebuild its private ACL safely. Recovery never adds guild powers to Unverified/Quarantined roles or privileged channel grants to membership-control roles, and cannot turn the selected Verified role into a moderation role, even with `allow_privileged`. Execution and reconciliation check current settings and live membership-role permissions again; changed restrictions require a new dry run, and unsafe roles require repair. These controls cannot override another administrator's concurrent changes or Discord's Administrator permission.

## Persistence, execution and restart behavior

Plans are short-lived owner-reviewed authorizations, normally valid for one hour. The plan and its actions/maps are committed before Discord changes. Each action acquires the shared guild lock, checks current authority, permissions/hierarchy, dependencies and expected state, records `running` before REST, and commits confirmed outcomes with mappings afterward. There is no transaction spanning Discord and MariaDB, and external administrators can still change Discord state between reads and writes.

Plan states distinguish `draft`, `running`, `completed`, `review`, `cancelled`, and `expired`. Action states distinguish `planned`, `running`, `applied`, `skipped`, `blocked`, `conflict`, and `review`. Reports retain per-object results and unresolved dependencies. `completed` does not mean an unsupported or blocked object was magically restored: read the counts and outcomes.

No restore auto-starts or blindly retries after a restart. Confirmed applied actions and mappings persist. A call left `running` or an ambiguous response is uncertain and requires review. Explicit reconciliation needs the intended target, the bot's exact audit reason/identity, matching desired configuration and timing evidence before it can confirm a mapping; matching names are insufficient. If proof is unavailable, leave the action unresolved and review manually.

A restore also holds new verification grants. Recovery state and the global defense hold are separate; cancelling or finishing a plan does not silently restore access or clear other incidents. The owner must review and release the applicable defense/raid hold separately. Existing Verified members retain their access.

Completed plans can repair Spectrum Security's role/channel references only when their current values still match the reviewed preimage and the replacement passes safety checks. Recreating a quarantine role repoints active cases and leaves bounded reapplication to the quarantine worker; it does not restore ordinary access roles. Reports identify conflicts and references requiring manual repair.

Restoration is bounded and can conflict with fresh owner/admin changes rather than overwrite them. It cannot contain the owner, edit managed/default roles, work above the bot's role hierarchy, revive deleted history, or eliminate Discord API outages/rate limits.

## Command reference

Use Discord's registered option descriptions for the final argument names. The recovery command group provides:

| Command | Purpose |
|---|---|
| `snapshot` | Capture and encrypt current supported configuration; optional label |
| `list` | List stored snapshot metadata for this guild |
| `export` / `import` | Export an encrypted snapshot or authenticate a supplied same-guild export |
| `plan` | Create a dry-run missing-object or selective rollback plan, with scoped IDs and explicit risk approvals |
| `inspect` | Paginate the plan's actions, dependencies and outcomes |
| `execute` | Owner-confirmed execution of a bounded batch |
| `reconcile` | Confirm a previously uncertain action using exact target/state/audit evidence |
| `cancel` | Stop further plan execution without automatically undoing applied changes |
| `report` | Download/read the complete per-object result and mapping report |
| `timeline` | View a bounded owner-only incident/recovery timeline |
| `delete` | Owner-confirmed deletion of an eligible unreferenced snapshot |

The application bounds retention to at most one hundred snapshots and two hundred plans per guild. Referenced snapshots cannot be deleted through the owner command. Keep exported backups and use a deliberate operator retention procedure when limits are reached; do not delete live journals or mappings to make room during a recovery.

## Before production recovery

On a disposable guild, capture a baseline, remove a disposable role/category/channel, reconstruct it, and verify every new ID and permission overwrite. Exercise selective rollback after changing a field, introduce a conflicting edit after planning, deny required permissions, simulate a process/database interruption, and test reconciliation. Reimport an exported encrypted snapshot with the retained keyring. Verify that unsupported objects are reported, no member role assignments are granted, and no unrelated objects are deleted or adopted by name.

The delivery contains no Phase 5 dashboard. Continue using owner-only Discord commands and the reports for this release.
