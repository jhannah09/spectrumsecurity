# Sentinel improvement plan | 17 December 2026

Prioritize recoverable verification. Three of four reporters could not complete entry. Help members recover without weakening the gate. Measure completion within ten minutes of failure and staff interventions per failed join. Block rollout on any unauthorized grant or cross-guild disclosure.

## Evidence

Four first-hand GitHub issues from four communities on one platform, all unrated and older than 18 months. All findings are thin. This falls short of 100 reviews across three sources. Counts describe this sample only. Replies provide context and do not add votes. Historical reports cannot establish current defects or superiority. Use quotes only for research.

- [R1 · 2024-12-02](https://github.com/FreeCAD/FreeCAD/issues/18249) — “I am trying to log in to the `FreeCAD` `Discord server`, but cannot write and it is only giving me this `Wick app` nonsense.”
- [R2 · 2023-06-29](https://github.com/ChainMovers/suibase/issues/61) — “Clicking to see the attachment doesnt do anything.”
- [R3 · 2023-04-12](https://github.com/starknet-foundation/starknet-website/issues/264) — “Join discord group error, wick robot verification code refresh frequency is too large, the user verification code before the completion of input, the verification code is refreshed, try several times are unable to join.”
- [R4 · 2021-09-29](https://github.com/duino-coin/duino-coin/issues/1031) — “Has the account been temporarily or permanently blocked?”

[FreeCAD staff](https://github.com/FreeCAD/FreeCAD/issues/18249#issuecomment-2512282425) manually verified R1. Both they and [Suibase staff](https://github.com/ChainMovers/suibase/issues/61#issuecomment-1613748688) reported other successful joins. [Duino-Coin staff](https://github.com/duino-coin/duino-coin/issues/1031#issuecomment-938382191) attributed the Discord closure to Wick and distinguished it from the mining issue. No confirmed false ban.

The browser failed to start. GitHub supplied the original threads. Reddit, Top.gg and Trustpilot returned 403. Hacker News and Discord Bot List yielded no usable reports. [Wick features](https://docs.wickbot.com/intro/features/) documents existing anti-nuke monitoring. No current changelog was verified. [Wick Premium](https://wickbot.com/premium) exposed a plans button but no amounts in accessible text. Zero verified pricing complaints. Check live terms and interview current paying and former admins about renewals and cancellations before making price comparisons.

## Ranked complaints

1. Blocked verification, 3 reports / 1 source. [“Clicking to see the attachment doesnt do anything.”](https://github.com/ChainMovers/suibase/issues/61) and [“try several times are unable to join.”](https://github.com/starknet-foundation/starknet-website/issues/264)
2. Unclear raid consequences, 1 / 1. [“Has the account been temporarily or permanently blocked?”](https://github.com/duino-coin/duino-coin/issues/1031)

## Missing features requested by name

None, 0 reports / 0 sources. [“How should I use these hashes:”](https://github.com/FreeCAD/FreeCAD/issues/18249) asks for help. The following designs are inferred.

## Ranked unsolved jobs

1. Regain access after a failed challenge, 3 / 1. [“Tried removing the discord and joining again. No win there.”](https://github.com/ChainMovers/suibase/issues/61)
2. Understand which service is affected and when to return, 1 / 1. [“What has been the problem to correct it?”](https://github.com/duino-coin/duino-coin/issues/1031)

## Ranked changes

Direct evidence, safety impact and effort drive order. Static comparison against discord-sentinel-v4.8.1. Test the proposals against both current bots in controlled guilds before claiming an advantage.

1. **P0 · Verification failure reference** (S, R1–R3, /replica-build). src/web/server.js handles expired links, Cloudflare errors and queued grants. Give each failure a safe next step and opaque expiring ID. Restrict lookup to authorized guild staff. Test all three states without leaking tokens or asking queued members to repeat verification.

2. **P0 · Challenge expiry and load guidance** (M, R2–R3, /replica-build). src/discord/verification.js already gives a link lifetime and preserves live links during cooldown. Add a server-derived deadline, accessible expiry warning and stalled Turnstile fallback to the web form. Test blocked scripts, mobile delays and expiry during entry. Preserve attempt limits and avoid silent refresh.

3. **P1 · Stuck member review queue** (M, R1, /replica-build). Extend automatic grant retry in src/web/server.js with a guild-scoped unresolved case list. Show stage, age and outcome. Only retry passed grants after checking current membership, quarantine and holds. Test concurrent retries, rejoin and cross-guild denial.

4. **P1 · Raid and defense hold explanations** (S, R4, /replica-build). Combine src/security/raid.js state and existing incident messaging in src/discord/verification.js. Distinguish personal cooldown, timed pause and indefinite review privately for reachable members. Show next check only when known. Test overlapping holds without exposing detection thresholds. Discord can prevent contact with blocked joiners.

5. **P1 · Incident recovery handoff** (M, R4 indirect, /replica-build). Combine /recovery report and /defense status in a private owner checklist after each batch. Show outstanding actions and remaining verification blockers. Test that a successful restore never clears an unresolved hold. Keep /defense release explicit. No direct anti-nuke complaint supports this extension.

6. **P1 · Per-server cost and downgrade preview** (S discovery, 0 reports, /replica-launch). No billing flow identified in reviewed apps/dashboard/app routes. Prototype one and multiple server totals, currency, renewal date, cancellation and retained protections. Ask admins to predict their next charge and downgrade outcome. Validate demand and costs before building checkout or promising free protection.

## Positioning to test

1. **Recommended** — For admins losing legitimate joins, Sentinel gives members a clear retry path and staff a private failure reference. Entry failures, 3 reports / 1 source.
2. For volunteer moderators handling exceptions, Sentinel tracks stalled access through resolution. Manual intervention, 1 report / 1 source.
3. For communities under attack, Sentinel explains when to check back without exposing detection rules. Raid confusion, 1 report / 1 source.

These benefits are proposed. Revisit the ranking after recruiting recent users from independent sources.
