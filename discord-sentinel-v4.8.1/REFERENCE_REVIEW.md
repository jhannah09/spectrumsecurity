# Self-hosted reference review

Inspected 18 November 2026 (Asia/Manila): the self-hosted discord-protection-bot project, commit `ddb29dbb63c263781a321c2105e6c70dc51ab16b`. The user clarified that this is the self-hosted project. This review does not identify it as the hosted service's source. The reference was read without installing dependencies or executing its entry point; no reference implementation code is copied into Spectrum Security.

| Reviewed area | Reference code observed | Spectrum Security 4.3 behavior |
|---|---|---|
| Channel/role deletions | `src/events/channels.js` and `roles.js` listen to lifecycle events, fetch one recent audit entry and use its executor without binding its target to the deleted object's ID | Audit Gateway ingestion plus bounded lifecycle fallback with exact action, target, guild provenance and timestamp correlation; shared persistent audit-ID dedupe |
| Bot spam | `src/events/antispam.js` returns early for `message.author.bot`; supports message deletion and user timeout | Disjoint message bursts enter a decaying metadata score; official bot accounts enter behavioral scoring, or the separately selected explicit spam ban policy; human staff spam exemptions do not exempt attacking bots |
| Outcome reporting | Channel/role mutations catch errors locally and then continue to the success log statement | Planned/running/applied/review journal; fresh Discord ban readback is required for confirmed `applied` proof; uncertainty is retained without blind repetition |
| Restart and repeat evidence | Channel/role activity uses process-local arrays | Deduplicated durable destructive-action evidence, fresh-evidence preflight rechecks and independently qualifying post-ban successor incidents; metadata spam counters remain process-local |
| Trust and permissions | Configurable whitelist roles bypass those handlers | No general administrator bypass for destructive-action detection; fresh owner/self exclusions, policy, permissions and hierarchy still constrain enforcement |
| Scope retained/excluded | Reference advertises an editable dashboard, role creation and generic role/server edit monitoring, links and bot-addition rules | This delivery keeps Phase 5 excluded as requested. It includes the documented anti-nuke signal set, native AutoMod and encrypted owner-reviewed configuration recovery; it does not claim complete feature parity |

These are source-level comparisons against the stated commit. They establish specific implementation differences, not a measured speed, accuracy or market superiority claim. Controlled comparative live tests are still required; a local SDK/MariaDB test cannot establish how either service behaves in a real guild under Discord rate limits.

Source links and original comparison notes are archived under replica/research/REFERENCE_REVIEW.md.
