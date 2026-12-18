import { pathToFileURL } from 'node:url';
import { evaluateDefense, DEFAULT_POLICY } from '../src/core/defense-policy.js';

/**
 * Deterministic detection-rule replay.
 *
 * What this measures: given a scripted stream of already-attributed audit events,
 * how many of the attacker's actions have been performed when the detection rules
 * first name them (or the guild), and whether ordinary administration trips the
 * rules. It runs the real `evaluateDefense` with the default policy.
 *
 * What it does NOT measure: Discord Gateway/audit-log delay, REST rate limits,
 * role hierarchy, containment latency, restarts, or any other bot. Those need a
 * disposable server (see BENCHMARK.md). "Actions before finding" is therefore a
 * lower bound on damage, not a measured containment time.
 */
const T0 = 1_800_000_000_000;
const GUILD = '100000000000000001';
export const ACTORS = Object.freeze({
  attacker: '200000000000000001', moderator: '200000000000000002', ticketBot: '200000000000000003', admin: '200000000000000004'
});

const series = (kind, actorId, count, gapMs, startMs = 0) =>
  Array.from({ length: count }, (_, i) => ({ kind, actorId, at: startMs + i * gapMs }));
const accounts = (kind, count, gapMs) =>
  Array.from({ length: count }, (_, i) => ({ kind, actorId: `3000000000000000${String(10 + i)}`, at: i * gapMs }));
const sorted = steps => steps.slice().sort((a, b) => a.at - b.at);

/** expect: { actorActions } | { guildEvent } | { undetected: true } | { flagged: boolean } */
export const SCENARIOS = Object.freeze([
  // ---- attacks ----
  { id: 'wipe-channels-fast', group: 'attack', title: '30 channel deletions, 4/s', attacker: ACTORS.attacker,
    steps: series('channel_delete', ACTORS.attacker, 30, 250), expect: { actorActions: 2 } },
  { id: 'wipe-roles-fast', group: 'attack', title: '30 role deletions, 4/s', attacker: ACTORS.attacker,
    steps: series('role_delete', ACTORS.attacker, 30, 250), expect: { actorActions: 2 } },
  { id: 'mass-ban', group: 'attack', title: '20 member bans, 3/s', attacker: ACTORS.attacker,
    steps: series('member_ban', ACTORS.attacker, 20, 300), expect: { actorActions: 4 } },
  { id: 'mass-kick', group: 'attack', title: '20 member kicks, 3/s', attacker: ACTORS.attacker,
    steps: series('member_kick', ACTORS.attacker, 20, 300), expect: { actorActions: 5 } },
  { id: 'channel-flood', group: 'attack', title: '50 channel creations, 5/s', attacker: ACTORS.attacker,
    steps: series('channel_create', ACTORS.attacker, 50, 200), expect: { actorActions: 4 } },
  { id: 'role-flood', group: 'attack', title: '50 role creations, 5/s', attacker: ACTORS.attacker,
    steps: series('role_create', ACTORS.attacker, 50, 200), expect: { actorActions: 10 } },
  { id: 'prune-then-wipe', group: 'attack', title: 'member prune, then channel deletions', attacker: ACTORS.attacker,
    steps: [{ kind: 'member_prune', actorId: ACTORS.attacker, at: 0 }, ...series('channel_delete', ACTORS.attacker, 10, 500, 1000)], expect: { actorActions: 2 } },
  { id: 'privilege-escalation', group: 'attack', title: 'two dangerous permission grants', attacker: ACTORS.attacker,
    steps: series('privilege_grant', ACTORS.attacker, 2, 2000), expect: { actorActions: 2 } },
  { id: 'slow-wipe-30s', group: 'attack', title: 'channel deletion every 30 s', attacker: ACTORS.attacker,
    steps: series('channel_delete', ACTORS.attacker, 10, 30_000), expect: { actorActions: 2 } },
  { id: 'coordinated-6-accounts', group: 'attack', title: '6 hijacked accounts delete one channel each', attacker: null,
    steps: accounts('channel_delete', 6, 300), expect: { guildEvent: 5 } },
  { id: 'evasion-61s', group: 'attack', title: 'KNOWN LIMIT: one channel deletion every 61 s', attacker: ACTORS.attacker,
    steps: series('channel_delete', ACTORS.attacker, 10, 61_000), expect: { undetected: true } },
  // ---- legitimate activity ----
  { id: 'moderator-bans-3', group: 'legitimate', title: 'moderator bans 3 spammers in 30 s', attacker: null,
    steps: series('member_ban', ACTORS.moderator, 3, 10_000), expect: { flagged: false } },
  { id: 'emoji-cleanup-9', group: 'legitimate', title: 'admin deletes 9 unused emoji in 20 s', attacker: null,
    steps: series('emoji_delete', ACTORS.admin, 9, 2000), expect: { flagged: false } },
  { id: 'server-setup', group: 'legitimate', title: 'admin creates 3 roles and saves 3 server settings in 30 s', attacker: null,
    steps: sorted([...series('role_create', ACTORS.admin, 3, 5000), ...series('guild_update', ACTORS.admin, 3, 5000, 2500)]), expect: { flagged: false } },
  { id: 'ticket-bot-untrusted', group: 'legitimate', title: 'ticket bot closes 5 tickets in 10 s (not trusted)', attacker: null,
    steps: series('channel_delete', ACTORS.ticketBot, 5, 2000), expect: { flagged: true }, known: 'false positive until the bot is trusted' },
  { id: 'ticket-bot-trusted', group: 'legitimate', title: 'same, ticket bot on the trusted list', attacker: null,
    steps: series('channel_delete', ACTORS.ticketBot, 5, 2000), policy: { trustedActorIds: [ACTORS.ticketBot] }, expect: { flagged: false } },
  { id: 'moderator-kicks-5', group: 'legitimate', title: 'moderator kicks 5 members in 40 s', attacker: null,
    steps: series('member_kick', ACTORS.moderator, 5, 10_000), expect: { flagged: true }, known: 'false positive at the default threshold; raise actor_score or trust the account' },
  { id: 'restructure-admin', group: 'legitimate', title: 'admin deletes 1 channel, creates 2, in 20 s', attacker: null,
    steps: sorted([{ kind: 'channel_delete', actorId: ACTORS.admin, at: 0 }, ...series('channel_create', ACTORS.admin, 2, 10_000, 5000)]), expect: { flagged: true }, known: 'false positive at the default threshold for a non-owner administrator' },
]);

function materialize(steps) {
  return steps.map((step, index) => ({ id: `bench-${index}`, guildId: GUILD, actorId: step.actorId,
    targetId: `4000000000000${String(index).padStart(5, '0')}`, kind: step.kind, occurredAt: T0 + step.at, details: {} }));
}

/** Feed events in order, as the live bot would, and record the first findings. */
export function replayScenario(scenario) {
  const policy = { ...DEFAULT_POLICY, ...(scenario.policy ?? {}) };
  const events = materialize(scenario.steps);
  const history = [];
  const actorFindings = new Map();
  let guildFinding = null;
  events.forEach((event, index) => {
    const findings = evaluateDefense(history, event, policy);
    history.push(event);
    for (const finding of findings) {
      if (finding.ruleId === 'nuke.actor-burst' && !actorFindings.has(finding.actorId)) {
        actorFindings.set(finding.actorId, { eventNumber: index + 1, actorActions: history.filter(item => item.actorId === finding.actorId).length, score: finding.score });
      }
      if (finding.ruleId === 'nuke.guild-burst' && !guildFinding) guildFinding = { eventNumber: index + 1, score: finding.score };
    }
  });
  const attacker = scenario.attacker ? actorFindings.get(scenario.attacker) ?? null : null;
  return { id: scenario.id, totalEvents: events.length, actorFindings, attackerFinding: attacker, guildFinding,
    flagged: actorFindings.size > 0 || guildFinding !== null };
}

/** Compare one replay with its stated expectation. Returns an empty array when it matches. */
export function mismatches(scenario, result) {
  const { expect } = scenario, problems = [];
  if ('actorActions' in expect && result.attackerFinding?.actorActions !== expect.actorActions) {
    problems.push(`expected the attacker to be named after ${expect.actorActions} actions, got ${result.attackerFinding?.actorActions ?? 'never'}`);
  }
  if ('guildEvent' in expect) {
    if (result.guildFinding?.eventNumber !== expect.guildEvent) problems.push(`expected a guild finding at event ${expect.guildEvent}, got ${result.guildFinding?.eventNumber ?? 'never'}`);
    if (result.actorFindings.size) problems.push('guild-wide evidence must not name an actor here');
  }
  if (expect.undetected && result.flagged) problems.push('expected no finding');
  if ('flagged' in expect && result.flagged !== expect.flagged) problems.push(`expected flagged=${expect.flagged}, got ${result.flagged}`);
  return problems;
}

export function runAll(scenarios = SCENARIOS) {
  return scenarios.map(scenario => ({ scenario, result: replayScenario(scenario) }));
}

function describe({ scenario, result }) {
  if (scenario.group === 'attack') {
    if (scenario.expect.undetected) return `not detected (documented evasion)`;
    if (scenario.attacker) return result.attackerFinding ? `named after ${result.attackerFinding.actorActions} actions (score ${result.attackerFinding.score})` : 'NOT DETECTED';
    return result.guildFinding ? `guild finding at event ${result.guildFinding.eventNumber}, no account named` : 'NOT DETECTED';
  }
  return result.flagged ? `flagged${scenario.known ? ` (known: ${scenario.known})` : ''}` : 'not flagged';
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const rows = runAll();
  const width = Math.max(...rows.map(row => row.scenario.title.length));
  for (const group of ['attack', 'legitimate']) {
    console.log(`\n${group === 'attack' ? 'ATTACKS' : 'LEGITIMATE ACTIVITY'} (default policy unless stated)`);
    for (const row of rows.filter(item => item.scenario.group === group)) {
      console.log(`  ${row.scenario.title.padEnd(width)}  ${describe(row)}`);
    }
  }
  const bad = rows.filter(row => mismatches(row.scenario, row.result).length);
  console.log(`\n${rows.length} scenarios, ${bad.length} differ from their recorded expectation.`);
  console.log('Detection rules only: no Discord latency, rate limits, hierarchy or containment is modeled.');
  process.exitCode = bad.length ? 1 : 0;
}
