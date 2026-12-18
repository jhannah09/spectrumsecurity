# Validation — Spectrum Security 4.4.0

Performed 18 November 2026 (Asia/Manila) against this source tree. Tests use real MariaDB and installed Discord SDK implementations with a stubbed REST transport. No connection to a live Discord guild, attack, OAuth or Turnstile deployment was performed. These results do not establish superiority over the hosted service or the supplied self-hosted reference project.

## Results

| Check | Result |
|---|---|
| JavaScript syntax, `npm run check` | Passed for source, scripts and tests |
| Full suite with disposable MariaDB | **757 passed, 0 failed, 0 skipped**, including nested database/SDK regressions |
| Production container suite | **674 passed, 0 failed, 7 skipped**; the seven opt-in database groups ran in the host suite above |
| Locked production dependency installation | Passed with the locked production dependencies |
| `npm audit --omit=dev --json` | No reported vulnerabilities at the time of checking; dependency versions remain pinned |
| `npm run security:check` | Passed; no live environment credentials were supplied |
| Docker Compose | Base and recovery-secret overlay configurations passed `config --quiet` using temporary placeholders |
| Selected-database SQL exports | All four exports include migrations 001–014; none creates/selects a database |
| Earlier migration integrity | Migrations 001–012 match the delivered 4.3.0 archive byte for byte |
| Source archive | Contents and SHA-256 manifest verified after packaging; dependencies, live environment files, private keyrings and backup payloads excluded |

Full TAP evidence is retained in [validation/host-mariadb.tap](validation/host-mariadb.tap) and [validation/container.tap](validation/container.tap). The fresh dependency audit response is in [validation/npm-audit.json](validation/npm-audit.json). A passing dependency audit or local credential check cannot establish the absence of every vulnerability or undiscovered secret.

## Deletion and repeat-attack regressions

The SDK/MariaDB flow tests exercise actual `GuildAuditLogEntryCreate` actions and channel/role deletion models, installed audit/member/role/ban managers, the production audit handler, real database named locks, persistent evidence and confirmed ban readback. Covered paths include:

- Two attributed channel deletions and two role deletions reaching the default actor score and producing one confirmed bot ban.
- Missing audit Gateway delivery recovered by exact-target lifecycle fallback; a late original audit event cannot inflate the score or repeat the ban.
- A corrected hierarchy followed by fresh qualifying evidence resuming the same preflight-only incident, with no repeated role/quarantine fallback.
- Three independent unban/rejoin attack cycles producing separate incidents and bans; previous evidence cannot authorize a new attack response.
- Resolved predecessor/successor incidents, mixed open/resolved histories and late old audit triggers preserving the post-ban evidence boundary.
- Early audit delivery initializing missing configuration under observe mode and retaining evidence without an unauthorized ban.
- No inference of an individual attacker from guild/cohort evidence, and no automatic replay of planned/running/review/unknown ban intents.

Pure fallback tests also cover exact guild/action/target/time/executor correlation, missing permission and attribution, delayed audit availability, shared polling for rapid deletion waves, bounded queues/capacities, degraded warnings and shutdown cancellation.

## Spam scoring and bans

The shared score engine validates disjoint canonical message IDs, timestamps, membership and each rate burst. Tests cover 60 points per burst, integer-rounded linear decay, the default score 100 requiring repeated recent bursts, score expiry, rejected replay/future/prior-membership evidence, changed policies, capacity bounds and rolling full histories. Scoring applies to ordinary-member log/timeout actions as well as explicit spam bans.

The explicit-ban SDK/MariaDB tests prove that an Administrator bot can be banned while anti-nuke mode is observe and both anti-nuke attacker flags are off, because the owner separately selected the spam ban action. Nonstaff humans follow the same explicit spam policy; human staff, owner and Spectrum Security exclusions remain effective. Score evidence is persisted and independently recomputed against current settings before the ban. A separate database connection verifies committed incident/intent/running state before the SDK constructs the request. Bans preserve message history and require a fresh ban lookup.

Additional cases cover score-policy revocation after planning, member-cache churn, concurrency, multiple independent message bursts, no Message Content access, preflight-only refusal recovery with new evidence, and uncertain REST/DB outcomes remaining barriers across new monitors and reconnected pools. Counters are process-local and reset on restart; durable score decisions are evidence, not persistent counters.

## Scored message cleanup

Actual SDK/MariaDB tests follow score qualification, confirmed bot ban, then background cleanup across two original channels. Nine exact scored IDs use the installed bulk-delete path and one uses single deletion; unrelated other-user and unscored same-actor history remains intact. An independent physical database connection verifies the cleanup job is durably running before each mutation. Tests cover absent messages, incorrect authors, disabled cleanup, missing channel permissions, policy revocation after SDK lookups, changed membership, batch limits, queue/stop bounds, planned restart reconciliation and unknown deletion outcomes without replay. Metadata receipts and private alerts cannot change a completed member action.

## Automatic private logs

The SDK/MariaDB suite creates ten private log channels and their parent without creating a gate configuration, then repeats automatic setup without duplicate objects. It deliberately leaves the owner out of the SDK user cache to verify explicit overwrite types. For every creation, an audit event arrives before the REST response while the durable plan is running; the handler waits outside the urgent defense lock, matches the exact applied receipt, and produces no false nuke event/incident/hold. Copied reasons for another target still enter detection. An uncertain creation remains review and is never silently recreated. Real SDK delivery works for the private channel and blocks it after an extra View Channel grant.

Unit/runtime coverage includes automatic startup/join queues, current owner and permission checks, route caps, duplicate coalescing, pending cancellation, the log-completion hook, ban/unban/kick/timeout event routing, independent join logs with membership deduplication, quarantine state notifications and failure isolation, and detection routing for raid/spam/anti-nuke alerts. Changed managed privacy or ownership blocks delivery; unrelated routes are retained.

## Retained safeguards

The broader suite covers fresh server-owner checks, automatic command registration, verification concurrency and membership binding, safe verification-role selection, current gate/channel permission checks, quarantine persistence and release, native AutoMod serialization/drift handling, own-bot audit corroboration, token redaction, bounded queues, anti-raid holds and owner-reviewed encrypted configuration recovery. Recovery tests cover encryption and tamper rejection, dependencies, ID mappings, selective rollback, changed external state, safety overlays and uncertain response reconciliation.

Phase 5 and simulation/drill commands remain excluded. No mutation was applied to the user's running bot or production database from this development session. The user separately reported live incident and applied-ban output; that does not substitute for comparative live testing or a current server ban-list check.

## Environment and remaining validation

Host Node.js 24.22.1, npm 11.9.0, Docker 29.9.2 and disposable MariaDB 11.4.13 were used. The production image uses Node.js 24.22.3 on Alpine and the `node` user, with a read-only root filesystem, temporary `/tmp`, dropped capabilities and no new privileges. The TLS proxy CA was mounted only as a temporary build secret; certificate verification remained enabled and the CA is not shipped with the source.

Live tests remain necessary for real Discord permissions and role order, event latency, rate limits, native AutoMod, OAuth/Turnstile, false positives, reconnect/outage behavior and owner-reviewed recovery. No p95 performance target is claimed as measured. Windows/XAMPP behavior and older MariaDB variants were not exercised here. Recovery cannot restore deleted messages, original IDs, exact hierarchy positions or members' historical role assignments. Retain an independent protected recovery keyring and verify its backup before relying on encrypted exports.
