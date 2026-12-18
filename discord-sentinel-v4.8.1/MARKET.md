# Market comparison and the claim we can support

Reviewed official public documentation on 15 November 2026. This is a documentation comparison, not a head-to-head performance test. No claim of market superiority or guaranteed future protection is established by this release.

## Documented competitors

| Product | What its official documentation describes | What this means for Spectrum Security |
| --- | --- | --- |
| Hosted bot features | Anti-nuke monitoring, quarantine, bypass monitoring, adaptive message heat, join-raid protection and panic modes. | Detection, containment and multi-signal scoring already exist in established products. Their presence here does not establish an advantage. |
| Hosted bot backups | Backups and synchronization after anti-nuke events, with owner-controlled backup operations. | Spectrum Security Phase 4 adds encrypted metadata snapshots, owner-reviewed role/channel reconstruction and selective configuration rollback. Deleted messages, original IDs, exact positions and member role assignments are not reconstructed. Feature names alone do not establish equivalent recovery coverage or performance. |
| [Security Anti-Nuke](https://docs.securitybot.gg/anti-nuke/anti-nuke) | Per-action limits, privilege escalation detection, dangerous-role assignments, bot additions, and a fixed 10-minute counter duration. | Spectrum Security's configurable rolling window is a documented difference. Its effectiveness depends on tuning and testing. |
| [Security Beast Mode](https://docs.securitybot.gg/other-modules/beast-mode) | A server-wide dangerous-action score that activates automatic punishments. | Coordinated activity detection is not unique to Spectrum Security. Spectrum Security uses an aggregate finding for a verification hold; actor containment still requires that actor's own evidence. |
| [Beemo](https://docs.beemo.gg/) | Dynamic userbot-raid detection and automatic bans; the documentation describes its algorithm as nonconfigurable. | Spectrum Security offers a different operator-control model: inspectable rules, observe mode, configurable thresholds and a hold on new verification grants. This comparison does not measure which model detects raids better. |

Public documentation cannot establish whether a competitor internally uses audit-event deduplication, durable journals, equivalent restoration checks, or additional unpublished signals. Do not turn missing documentation into a claim that a feature is absent.

## Spectrum Security's supported focus

This package extends the supplied MySQL/OAuth/Turnstile join gate with inspectable rules and evidence-backed operational control:

- Versioned, configurable detection rules and observe mode before enforcement.
- Exact audit-entry actors, durable evidence and incident records, and an action journal.
- Join bursts combined with account-age signals; account age alone does not cause sanctions.
- Per-actor and server-wide activity scoring, without guessing an executor from the latest audit entry.
- A persistent hold on new verification role grants and owner-controlled enforcement/recovery.
- Dangerous-role removal from an eligible, attributed actor, with role snapshots and restoration checks against current permissions and membership.
- Token-aware logging/startup identity checks and optional scanning for token-shaped message content. Detection of a token-shaped string is a signal, not proof that it is a valid credential.

The supported use case is a self-hosted defensive foundation for servers whose owner wants to inspect and tune the behavior and review recovery. It is not feature parity with a mature managed moderation service. It does not provide mass bans, full server reconstruction, a message-history backup, or guaranteed containment of owners and higher-ranked members. API delivery, role hierarchy, availability and rate limits remain platform boundaries.

## the hosted bot 5.0.0 changelog comparison

Reviewed the hosted service's 5.0.0 release notes on 20 November 2026. That page is the 2023 release; the documentation site lists later 5.x versions (5.3.0 at review time) that were **not** reviewed, so this is a comparison against one release, not against the hosted bot today. It compares what each project says it ships; it is not a performance test and says nothing about which bot protects better.

| the hosted bot 5.0.0 item (paraphrased) | Spectrum Security status | Notes |
| --- | --- | --- |
| Interactive setup wizard for the most important settings | **Partly matched in 4.8** | `/defense setup` is a read-only checklist inside Discord with one next action. It guides; it does not change settings, and there is no web wizard. |
| Join-gate username filter with strict and wildcard words and sanitizing | **Matched in 4.8** | `/defense namefilter`. Sanitizing covers case, full-width and compatibility forms, combining marks, zero-width characters, separators, common leetspeak and a small Cyrillic/Greek lookalike table. Alert or quarantine action. Quarantine needs the join-gate record (see PROTECTION_UPGRADE.md). |
| Custom permission levels, including a whitelist for anti-nuke | **Different design** | Spectrum Security has an owner-managed trusted-account list (4.5) with a raised threshold, not an exemption, and no role-based trust or delegated permits. Only the server owner changes settings. |
| Log-only action so staff can review triggers | **Already covered** | Observe mode records and alerts without enforcing. |
| Recovery of bot ownership with a rescue key | **Not applicable** | Spectrum Security's authority is the Discord server owner; there is no separate bot-ownership account to lose. Snapshot keyrings are a different concern. |
| Domain blacklist in AutoMod | **Gap** | Not built. Spectrum Security manages native AutoMod mention, spam and language rules only. |
| Points-based warning system with automatic punishments | **Out of scope** | Spectrum Security is a defensive bot, not a moderation suite. |
| Slash-command moderation set and right-click user actions (ban, kick, timeout, quarantine) | **Gap / partly out of scope** | Quarantine exists as an owner command; there are no context-menu actions and no general moderation commands. |
| New dashboard, public website and documentation site | **Not built** | A dashboard is intentionally excluded (see ROADMAP.md, Phase 5). |
| Premium subscriptions and VIP panel | **Not applicable** | Self-hosted. |

The release notes also differ in form: the hosted bot release notes open with a short list of headline items and a migration section, and explain what each change means for a server owner. From 4.8.0 this project's entries follow that shape (highlights, upgrade notes, corrections, known limits, verification).

## What would establish an advantage

Use [BENCHMARK.md](BENCHMARK.md) to compare matched configurations. Publish measured damage before containment, false-positive rates, detection and containment latency, and behavior during restarts and failures. Include limitations and the competitor versions/configurations tested.

The release can support claims about specific implemented safeguards and locally passing tests. A claim that it outperforms the hosted bot, Security or Beemo needs repeatable live results. A claim that it is future-proof cannot be guaranteed; maintainable interfaces, pinned dependencies, policy validation and regression tests make it easier to adapt.

## Discord's common constraints

[Discord's audit-log resource](https://docs.discord.com/developers/resources/audit-log) documents nullable actor/target IDs, optional changed fields, 45-day log retention and merging for certain action types. [Gateway documentation](https://docs.discord.com/developers/events/gateway) associates audit-entry events with `GUILD_MODERATION`; the [audit-entry event reference](https://docs.discord.com/developers/events/gateway-events#guild-audit-log-entry-create) requires `VIEW_AUDIT_LOG`. All bots must work within these constraints.

Source links and original comparison notes are archived under replica/research/MARKET.md.
