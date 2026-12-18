# Inspection report

Source inspected: `discord-sentinel-phase2-mariadb-localhost.zip`. This report describes the uploaded implementation and the changes made in this upgrade. File paths refer to the relevant source modules; the upgraded files may have different line numbers. `VALIDATION.md` records the checks actually executed and distinguishes local database tests from unperformed live Discord/OAuth/Turnstile exercises.

## Material findings and fixes

| Priority | Finding in the upload | Upgrade |
|---|---|---|
| High | `src/discord/verification.js` assigned roles before proving that the supplied session ID was still the current granting session. Cached membership and a one-time raid check allowed stale leave/rejoin grants and hold races. | Bind sessions to join timestamp; fresh member/config/hold checks under the shared guild lock before and after REST changes, with compensating rollback on incomplete grants. |
| High | Gate roles were checked for editability but could be changed to carry privileged guild permissions. Verification could then assign an escalated role. | Require distinct, unmanaged, editable roles and fresh channel ACL checks. Unverified/Quarantined carry zero guild permission bits; the owner-selected Verified role is restricted to a positive ordinary-access allowlist. |
| High | `src/discord/commands.js` allowed any Manage Guild member to change settings, disable gating, or end containment. | Actual-owner mutation checks; managers receive inspection access only. Configuration shares the same guild serialization as grants/containment. |
| High | `src/security/raid.js` sent Discord's invite-pause PUT before persisting the raid state. A subsequent DB failure could leave an unjournaled remote pause and no durable local hold. | Persist planned state/evidence before remote mutation; retain an explicit degraded/uncertain state on API failure. |
| Medium | The fast raid rule used total joins **or** young-account joins and counted repeated events/rejoins. Account age alone or repeated membership churn could trigger server-wide effects. | Distinct-member evidence plus both thresholds; observe mode before automatic enforcement; bounded counter/cooldown handling. |
| Medium | Invite-pause reversal accepted a five-second timestamp difference and performed a read/write sequence without Discord compare-and-swap support. Another operator's pause could be cleared. | Do not automatically clear remote invite pauses. End the local hold separately; leave remote expiry/manual Discord review to the owner. |
| Medium | Raid transitions used a separate in-process queue; grants and configuration could race with containment. | One guild scheduling/named-lock mechanism for these bot operations, with urgent audit work prioritized over waiting joins. |
| Medium | `src/verification-store.js` counted pending OAuth states and inserted another without locking the owning session first. Concurrent requests could exceed its five-state allowance. | Lock the session row before checking/inserting OAuth states. |
| Medium | Spam cooldown state could grow between six-hour cleanup runs; timeout eligibility/configuration could be stale. | Bounded/pruned state and fresh checks before an owner-enabled timeout; detection persisted before action. |
| Medium | Migration application lacked schema locking and checksum history. The upgrade SQL forced `USE sentinel`, ignoring a custom selected database. | Locked, tracked, additive MariaDB migrations; existing-database import targets the explicitly selected database. |
| Deployment | The uploaded Dockerfile used `npm install`, had no lockfile, and ran the service as root with writable runtime storage. | Locked `npm ci`, source ownership for the runtime user, nonroot/read-only bot container, dropped capabilities, and no-new-privileges. |
| Hygiene | The local secret checker inspected a limited set of directories, and logging had narrower bounds/redaction behavior. | Broader bounded project-file hygiene checks, recursive configured-secret/token redaction, and safer error handling. |

## Restored capabilities

The uploaded Phase 2 source did not contain the previous build's audit-log anti-nuke ingestion, persistent defense evidence/action journals, application identity preflight, or optional token-leak scanner. Those modules are restored and integrated with MariaDB and the Phase 2 raid hold. Their absence was a feature regression, not evidence that every other uploaded feature was insecure. Owner-managed native AutoMod profiles additionally provide Discord-side spam/mention-raid filtering and optional strict keyword presets, with journaled managed IDs and drift checks.

The original localhost HTTP loopback binding and OAuth/Turnstile account-binding design were retained. Localhost links still work only on the computer opening them, and official test keys remain unsuitable for public protection.

## Remaining limits

- Discord may deliver an event after damage has occurred, delay/rate-limit a response, or omit attribution/change fields. There is no full audit backfill after downtime.
- Owner/higher-ranked actors, managed dangerous roles, independent channel/member permission grants, and external webhook credentials limit containment. Role removal is not full server rollback.
- Legitimate bursts may trigger rules. Old-account raids, slow activity, new permission/action types, and behavior below configured thresholds can evade detection. Fast telemetry resets on restart; persistent defense evidence/holds do not.
- A shared guild lock serializes this bot's operations; it cannot lock external administrators or make Discord and MariaDB one transaction. Calls with uncertain outcomes require owner review.
- Ending local raid state does not clear a remote invite pause. Defense and raid holds are independent and both must be clear for new verification grants.
- Native AutoMod presets can produce false positives and miss threats; Discord-side filtering is not proof of comprehensive content safety. Rule management can be limited by guild features, existing rule quotas, and permissions.
- Token pattern scanning is heuristic and content-only. It cannot revoke credentials or protect a compromised host. Deletion does not undo disclosure.
- The rules and recovery design do not establish superiority over commercial products. Controlled live benchmarks are still required.

## Additional Phase 3 inspection

The uploaded `discord-sentinel-phase3-mariadb-localhost.zip` adds anti-nuke scoring and category log channels. Its useful alert routing, private log setup, join batching, and overwrite signals are retained. Its enforcement worker is replaced because it serializes per actor rather than per guild, removes roles before saving removal evidence, trusts cached containment state, exempts all explicitly trusted actors and the bot itself, and timestamps evidence at receipt without rejecting stale/future entries. The replacement shares the grant/containment lock, journals before mutation, checks fresh membership and role fingerprints, treats uncertain calls as review, and correlates expected self restores with database evidence.

A further migration defect was found during integration: splitting SQL blindly on semicolons breaks comments present in the uploaded alert migration. The new parser respects comments and quoted literals, and rejects incomplete literals. Phase 2 and Phase 3 upgrade preservation are exercised against a disposable MariaDB instance; see `VALIDATION.md` for the complete results.
