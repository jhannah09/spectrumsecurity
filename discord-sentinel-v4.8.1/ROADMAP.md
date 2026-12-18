# Security, recovery, and resilience roadmap

This release builds **Phase 4 — Recovery from the user's original roadmap**. **Phase 5 — Advanced Platform is intentionally left out**, as requested. The earlier expanded roadmap renumbered recovery and resilience; the table below preserves the original Phase 1–5 meanings so an excluded dashboard is not confused with the recovery work delivered here.

The objective is high practical assurance within Discord's role hierarchy, event delivery and API limits. A phase's implementation and its live validation are separate. Read `PHASE4_GUIDE.md` for recovery scope and `VALIDATION.md` for evidence actually collected. No phase guarantees universal prevention, future-proofing or superiority over commercial bots.

## Eight workstreams and their release gates

| Phase/workstream | Protection and resilience requirements | Exit gate and release status |
|---|---|---|
| **0 — Threat model and trusted operation** | Model compromised members, staff, other bots, Spectrum Security's own token/host, dependencies, database and operator error. Inventory privileges; separate runtime, migration and recovery keys. Pin dependencies, constrain containers, redact secrets and maintain an independent owner recovery path. | Reviewed trust model and permissions; token/key rotation and clean-redeployment drills; no live secrets in source/artifacts. Existing controls are present, while independent infrastructure assurance remains an operator responsibility. |
| **1 — Secure foundation and verification** | Bind Discord OAuth identity, one-time state, browser challenge, current membership and granting session. Enforce safe gate roles, fresh checks, shared-lock pre/post conditions, bounded retries, compensation and HTTPS production. | Zero unauthorized Verified-role grants in defined concurrency/fault tests, plus real test-account channel/role exercises. Implemented defensive foundation; topology-specific live validation remains required. |
| **2 — Raid defense and AutoMod** | Distinct multi-signal join detection, observe/enforce stages, bounded metadata-only decaying spam scores and explicit journaled bot/user bans, native mention/spam filters, optional strict language presets, journaled invite pauses and persistent verification holds. Preserve unrelated native rules and stronger existing restrictions. | Normal bursts and attack replays behave as reviewed; no age-only cohort punishment; resource bounds and native-rule drift/ownership checks pass. Implemented; production quotas, permissions and false positives need live validation. |
| **3 — Anti-nuke and compromised identity response** | Exact audit attribution, anonymous guild evidence without guessed sanctions, destructive/privilege/overwrite signals, suspicious own-bot actions and corroborated expected operations. Bounded hierarchy-aware containment, journaled bot bans and owner-enabled user-account attacker bans, rapid channel-creation/message-rate signals, durable journals and owner recovery. | Duplicate, stale/delayed, multi-actor, forged-reason, managed/default-role, higher-role and ambiguous API scenarios pass. No permanent trust-list detection bypass. Implemented core with documented Discord coverage limits. |
| **4 — Configuration recovery and selective rollback** | Versioned encrypted snapshots, same-guild authenticated export/import, safety-baseline capture, dry-run missing/rollback plans, explicit risk approvals, dependency checks, persistent old/new IDs, bounded owner execution, audit-backed reconciliation, incident timelines and object-level reports. | Capture/export/reimport/reconstruct supported disposable configuration; preserve unrelated/current changes; prove no blind retry or name-based adoption. **Built in this release within the scope below.** Live recovery drills remain required. |
| **5 — Advanced platform** | Administrative dashboard, multi-server management, interactive policy-simulation UI and the separate OAuth/session/RBAC/CSRF/tenant-isolation controls those interfaces would require. | **Explicitly deferred and not built.** The existing verification web endpoints are not an administrative dashboard. No new platform access surface is added by Phase 4. |
| **6 — Failure resilience and continuity** | Priority/backpressure, bounded queues, degraded states, retry budgets, readiness/lag metrics, crash recovery and independent native protection. Before distributed scaling, implement guild ownership leases/fencing and test split brain. Keep out-of-band owner alerts/recovery. | Inject database loss, Discord 429/5xx, slow requests, reconnect gaps and crashes at journal transitions. The current single-authoritative-process model has bounded queues and durable response/recovery records; full distributed failover and infrastructure circuit-breaker/observability coverage remain future work. |
| **7 — Continuous security assurance** | Replay/fuzz/concurrency/fault tests, dependency/advisory review, SAST/SCA, SBOMs, signed build provenance, staged releases, independent review and recurring recovery/red-team exercises. | Reproducible evidence and artifacts; accountable disposition of critical findings; rollback/rotation/restore drills before broad rollout. The local suite is included; a complete externally audited release pipeline is not claimed. |

Resilience and assurance apply across the product rather than waiting for earlier features to finish. Leaving Phase 5 out does not remove the security gates for Phase 4 commands, exports or recovery authority.

## Phase 4 delivered scope

| Capability | Current release |
|---|---|
| Configuration snapshots | Fresh metadata for supported guild settings, roles, categories and text/voice/announcement/stage/forum/media channels, including parent and overwrite references |
| Confidentiality/integrity | AES-256-GCM authenticated envelopes with fresh nonces, bounded compression, schema validation and guild/purpose/object binding; independent rotatable keyring |
| Backup movement | Owner-only encrypted export/import for the same guild; operator downloads and retains an independent copy |
| Dry-run planning | Default missing-object reconstruction; explicit-ID selective rollback; blocked dangerous grants, member overwrites and safety downgrades unless approved |
| Recovery operation | Shared guild lock, fresh preconditions, durable planned/running/applied outcomes, bounded owner batches and persistent ID mappings |
| Uncertain outcomes | No automatic replay; exact target/state/bot-audit corroboration for explicit owner reconciliation, otherwise unresolved/manual review |
| Reporting | Bounded incident/recovery timeline, plan inspection and per-object reports including skipped, blocked, conflicted and unresolved dependencies |
| Retention | Bounded snapshot/plan quotas and owner deletion only for eligible unreferenced snapshots; broader retention remains an operator procedure |
| Membership isolation | Separate Quarantined role and persistent cases, owner-selected ordinary Verified role, fresh permission/ACL checks, and preservation of current gate/quarantine restrictions during historical recovery |
| Phase 5 interfaces | **Not included** |

Snapshot capture is not atomic across Discord REST requests. A recreated object receives a new ID. Exact hierarchy/positions are advisory rather than automatically reconstructed. Managed/default roles are never edited/recreated. Recovery does not delete unrelated objects, assign roles to members, restore message/post/thread history, or recreate asset bytes, integrations, invites/bans, native AutoMod rules and webhook credentials. Inspect exclusions and per-object outcomes rather than interpreting a completed plan as a perfect server clone.

An authenticated encrypted envelope is not an independently signed external attestation. It protects encrypted configuration, reviewed plans and applied receipts against modification without the key. A complete rollback to previously valid database contents needs an independent checkpoint to detect; a compromised host or operator holding the key can create valid data. Automatic off-site replication, separate signing infrastructure, hardware-backed keys, asset reconstruction and complete distributed disaster recovery remain additional deployment/product work. Exported backups and retained old keys need a tested owner-controlled recovery process.

## Security requirements across all phases

- **Least privilege and current authority:** only the freshly checked actual owner can perform recovery. Manager/Administrator permission alone is insufficient. The bot still cannot constrain the owner or act above its role hierarchy.
- **Evidence before mutation:** commit intentions before Discord calls and distinguish confirmed, failed and uncertain outcomes. Discord and MariaDB do not share a transaction. Never infer success or failure from a timeout alone.
- **No guessed identity or adoption:** unknown actors may contribute guild evidence without an inferred individual sanction. Snapshot names are display labels; only validated IDs, dependencies and corroborated outcomes establish mappings.
- **No automatic privilege restoration:** incident expiry, a passed challenge or an imported backup does not automatically restore dangerous roles. Snapshot integrity is not proof that old permissions should be reintroduced.
- **Membership controls survive recovery:** keep Unverified/Quarantined roles empty and the owner-selected Verified role within the ordinary permission allowlist. Preserve current channel isolation during historical restore. Quarantine removes conflicting removable roles and verifies actual member access; Administrator, managed-role or member-overwrite bypasses remain review cases, not successful containment claims.
- **Explicit risk approvals:** privileged permissions, personal overwrites and lower safety settings require review. Recovery must stop/report drift instead of silently overwriting unrelated changes or omitting privacy denies.
- **Protected keys and data:** keep keyring, runtime/migration credentials and off-host backups separately protected. Retain old keys across rotation. Lost keys cannot be recovered from encrypted database rows.
- **Bounded operation:** limit queues, fan-out, payloads, decompression, retained state, actions per batch and retries. Surface saturation/degraded behavior. Native protections can continue at Discord while the bot is disconnected; application containment cannot.
- **Compromised-bot response:** expected own actions need durable corroboration. A stolen bot token can act outside the process; maintain an independent path to reset credentials and rebuild trusted hosting.

## Performance and correctness objectives

These remain controlled-testing objectives, not advertised guarantees.

| Metric | Initial objective and measurement rule |
|---|---|
| Join processing | p95 under two seconds from local Gateway receipt to confirmed gate-role assignment at the declared workload and healthy Discord connectivity; report Gateway delivery lag separately |
| Threat decision | p95 under one second from ingestion to durable decision, including queue and database work |
| Containment/recovery completion | Measure occurrence-to-confirmation and ingestion/owner-execution-to-confirmation separately; include API/rate-limit delays and actions already completed before detection |
| Verification correctness | Zero unauthorized grants in defined concurrency, hold, membership-change and fault scenarios |
| Durable state | Preserve committed incident, hold, restore-plan, mapping and action state through process restarts against a durable database; do not claim preservation of events never received/committed |
| Recovery integrity | Account for every selected object with applied, skipped, blocked, conflicted, uncertain or unsupported/dependency outcome; no silent partial success |
| RTO/RPO | Set deployment-specific targets only after backup, key restoration, replication and recovery drills; no zero-RPO claim for Discord events or uncommitted requests |
| False-positive safety | Report alerts, holds, timeouts, role removals and recovery conflicts separately against legitimate administrative/join activity |
| Resource safety | Publish the tested guild/event rates and hard bounds; report drops, queue saturation and incomplete operations |

For each exercise preserve code/archive hash, policy/options, guild size and role order, host/database versions, workload/sample count, time source, API health, distributions and failures. Include legitimate bursts, delayed/duplicate events, multiple attackers, denied permissions, changed dependencies, database failure and crashes before/after REST responses. Run a complete encrypted export/reimport/recovery drill with the retained keyring. Use matched policies and workloads before making product comparisons.

Phase 4 is ready for production only after its applicable live exit gates have evidence. Phase 5 remains deferred unless the user explicitly requests it later.


## Known gaps from the 4.6 review (updated for 4.7)

These were identified when comparing the implemented behavior against published descriptions of commercial anti-nuke bots and are **not built**. They are listed so they are not mistaken for delivered features.

| Gap | Why it matters | Notes for a future change |
|---|---|---|
| Scheduled automatic snapshots | Recovery is only as good as the newest snapshot, and snapshots are manual today. | Needs retention against the 100-snapshot quota, a keyring available to a background job, and a guard so a snapshot is never taken during an open incident or hold (it would overwrite a good baseline with a damaged one). |
| Restricting who may add bots | `bot_add` is only a scored signal; an unapproved bot is not removed. | Needs a journaled kick path with the same fresh-membership and hierarchy checks as the bot ban. |
| Mass timeout, channel/role edit and thread-deletion signals | Not scored. | Edits are high-volume in normal reorganization, so they need an alert-only tier rather than the containment threshold. |
| Anti-nuke without the verification web stack | **Partly delivered in 4.7** as `VERIFICATION_ENABLED=false`: audit-log anti-nuke, recovery, logging and `/defense audit` run. Raid detection, spam scoring and quarantine do **not**, because they read the `guild_security` row that only `/security init` creates. | Make the three gate-role columns nullable (migration), add a way to create the row without a gate, and decouple raid/spam/quarantine from `enabled`. Needs a live MariaDB to validate. Still needs a host; there is no hosted invite-and-go option. |
| Delegated co-owners | Only the literal server owner can change settings. | Security-sensitive: any delegate widens the compromise surface. |
| Live head-to-head evidence | No claim of outperforming another bot is supported. | Follow `BENCHMARK.md` with matched configurations and record damage before containment, false positives and latency. |

## Gaps from the hosted bot 5.0.0 release-notes comparison (4.8)

See `MARKET.md` for the full table. Items not built:

| Gap | Notes |
|---|---|
| Domain blacklist for AutoMod | Would be a Spectrum Security-owned native keyword rule with the same ownership and drift checks as the existing rules, and a protected list (never block Discord's own domains). |
| Right-click user actions (quarantine and similar) | A user context-menu command. Needs care: it lets a staff account act in one click, so it should be owner-only or journaled the same way as `/security quarantine`. |
| Role-based trust or delegated permits | Security-sensitive. If added, delegates should only be able to make protection stricter, never to trust accounts, raise thresholds or switch to observe. |
| Points-based warning system | Out of scope for a defensive bot. |
| Web dashboard | Phase 5, intentionally excluded. |
