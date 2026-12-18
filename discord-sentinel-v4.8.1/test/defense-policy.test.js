import test from 'node:test';
import assert from 'node:assert/strict';
import { DEFAULT_POLICY, evaluateDefense, maxWindowMs, validatePolicy } from '../src/core/defense-policy.js';

const NOW = 1_800_000_000_000;
function event(id, kind = 'channel_delete', overrides = {}) {
  return { id, guildId: 'guild', actorId: 'actor', targetId: `target-${id}`, kind,
    occurredAt: NOW, details: {}, ...overrides };
}
function joins(count, youngCount = count, interval = 1000) {
  return Array.from({ length: count }, (_, i) => event(`join-${i}`, 'member_join', {
    actorId: null, occurredAt: NOW - (count - i - 1) * interval, details: { young: i < youngCount },
  }));
}

test('defaults are observe-only and partial policy overrides normalize', () => {
  assert.equal(DEFAULT_POLICY.mode, 'observe');
  assert.deepEqual(validatePolicy(), DEFAULT_POLICY);
  const normalized = validatePolicy({ mode: 'enforce', joinThreshold: 20 });
  assert.equal(normalized.mode, 'enforce');
  assert.equal(normalized.joinThreshold, 20);
  assert.equal(normalized.windowSeconds, 60);
  assert.equal(maxWindowMs(), 60_000);
  assert.equal(maxWindowMs({ windowSeconds: 3600 }), 3_600_000);
});

test('policy accepts exact numeric bounds and validates channel ID', () => {
  assert.equal(validatePolicy({ windowSeconds: 5, joinThreshold: 3, youngAccountDays: 1,
    youngRatio: 0.1, nukeScore: 2, guildNukeScore: 2 }).windowSeconds, 5);
  assert.equal(validatePolicy({ windowSeconds: 3600, joinThreshold: 1000, youngAccountDays: 365,
    youngRatio: 1, nukeScore: 1000, guildNukeScore: 5000 }).joinThreshold, 1000);
  assert.equal(validatePolicy({ alertChannelId: '123456789012345678' }).alertChannelId, '123456789012345678');
});

test('malformed policies and unknown settings are rejected instead of coerced', () => {
  for (const policy of [null, [], 'enforce', new Date(), { version: 2 }, { mode: 'off' },
    { unknown: true }, { windowSeconds: '60' }, { windowSeconds: 4 }, { windowSeconds: 3601 },
    { windowSeconds: 5.5 }, { joinThreshold: 2 }, { youngAccountDays: 0 }, { youngRatio: 0 },
    { youngRatio: 1.01 }, { youngRatio: NaN }, { nukeScore: Infinity }, { nukeScore: 1 },
    { guildNukeScore: 5001 }, { alertChannelId: 123 }, { alertChannelId: 'bad' },
    { alertChannelId: '00000000000000000' }, JSON.parse('{"__proto__": {}}')]) {
    assert.throws(() => validatePolicy(policy));
  }
  assert.throws(() => validatePolicy({ [Symbol('unknown')]: 1 }));
  assert.throws(() => validatePolicy({ get mode() { throw new Error('getter executed'); } }), /data value/);
});

test('raid requires both a distinct-member burst and young account ratio', () => {
  const few = joins(11);
  assert.deepEqual(evaluateDefense(few, few.at(-1)), []);
  const established = joins(12, 7);
  assert.deepEqual(evaluateDefense(established, established.at(-1)), []);
  const cohort = joins(12, 8);
  const findings = evaluateDefense(cohort, cohort.at(-1));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].kind, 'raid');
  assert.equal(findings[0].actorId, null);
  assert.equal(findings[0].score, 12);
  assert.equal(findings[0].reasons.length, 3);
});

test('raid ratio cutoff is inclusive and missing age does not count as young', () => {
  const cohort = joins(10, 6);
  const policy = { joinThreshold: 10, youngRatio: 0.6 };
  assert.equal(evaluateDefense(cohort, cohort.at(-1), policy).length, 1);
  cohort[0].details = {};
  assert.deepEqual(evaluateDefense(cohort, cohort.at(-1), policy), []);
});

test('account age by itself and repeated joins by one member cannot trigger raid', () => {
  const single = event('join', 'member_join', { actorId: null, details: { young: true } });
  assert.deepEqual(evaluateDefense([single], single), []);
  const repeated = joins(20).map(e => ({ ...e, targetId: 'same-member' }));
  assert.deepEqual(evaluateDefense(repeated, repeated.at(-1)), []);
});

test('actor nuke threshold is inclusive and requires two distinct audit entries', () => {
  const first = event('a', 'channel_delete', { occurredAt: NOW - 1000 });
  const second = event('b', 'role_delete');
  const findings = evaluateDefense([first, second], second);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'nuke.actor-burst');
  assert.equal(findings[0].actorId, 'actor');
  assert.equal(findings[0].score, 10);
  assert.deepEqual(evaluateDefense([first], first, { nukeScore: 2 }), []);
  assert.deepEqual(evaluateDefense([first, event('b', 'webhook_create')], event('b', 'webhook_create')), []);
});

test('each destructive and privilege action has a deterministic weight', () => {
  const expected = { channel_delete: 5, role_delete: 5, member_ban: 3, member_kick: 2,
    webhook_create: 2, bot_add: 3, privilege_grant: 6 };
  for (const [kind, weight] of Object.entries(expected)) {
    const previous = event('a', kind, { occurredAt: NOW - 1 });
    const current = event('b', kind);
    const findings = evaluateDefense([previous, current], current, { nukeScore: 2 });
    assert.equal(findings[0].score, weight * 2, kind);
  }
});

test('current actor alone is eligible; delayed or missing attribution never guesses', () => {
  const attack = [event('a'), event('b')];
  const other = event('c', 'member_kick', { actorId: 'other' });
  assert.deepEqual(evaluateDefense([...attack, other], other), []);
  const unknown = event('d', 'role_delete', { actorId: null });
  assert.deepEqual(evaluateDefense([...attack, unknown], unknown), []);
});

test('guild aggregate detects coordinated actors without naming one', () => {
  const attack = Array.from({ length: 5 }, (_, i) => event(`audit-${i}`, 'channel_delete', { actorId: `actor-${i}` }));
  const findings = evaluateDefense(attack, attack.at(-1));
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'nuke.guild-burst');
  assert.equal(findings[0].actorId, null);
  assert.equal(findings[0].score, 25);
});

test('guild aggregate needs three audit entries even with a lower score setting', () => {
  const one = event('a', 'privilege_grant', { actorId: null });
  const two = event('b', 'privilege_grant', { actorId: null });
  assert.deepEqual(evaluateDefense([one, two], two, { guildNukeScore: 2 }), []);
  const three = event('c', 'webhook_create', { actorId: null });
  assert.equal(evaluateDefense([one, two, three], three, { guildNukeScore: 2 })[0].actorId, null);
});

test('duplicate evidence IDs count once and current event is authoritative', () => {
  const current = event('same');
  assert.deepEqual(evaluateDefense(Array(20).fill(current), current), []);
  const forgedDuplicate = { ...current, actorId: 'someone-else' };
  const previous = event('previous', 'role_delete', { occurredAt: NOW - 1 });
  const findings = evaluateDefense([forgedDuplicate, previous, current], current);
  assert.equal(findings[0].actorId, 'actor');
  assert.equal(findings[0].score, 10);
});

test('rolling windows include the boundary but exclude stale, future, and cross-guild evidence', () => {
  const current = event('current');
  const boundary = event('boundary', 'role_delete', { occurredAt: NOW - 60_000 });
  assert.equal(evaluateDefense([boundary, current], current)[0].score, 10);
  for (const invalid of [
    { ...boundary, occurredAt: NOW - 60_001 },
    { ...boundary, occurredAt: NOW + 1 },
    { ...boundary, guildId: 'different-guild' },
  ]) assert.deepEqual(evaluateDefense([invalid, current], current), []);
});

test('low-and-slow maintenance outside the window and joins cannot inflate nuke evidence', () => {
  const changes = Array.from({ length: 5 }, (_, i) => event(`change-${i}`, 'channel_delete', {
    occurredAt: NOW - (4 - i) * 61_000,
  }));
  assert.deepEqual(evaluateDefense(changes, changes.at(-1)), []);
  const join = event('join', 'member_join', { actorId: 'actor', details: { young: true } });
  assert.deepEqual(evaluateDefense([event('delete'), join], join), []);
});

test('malformed current events throw; malformed evidence is excluded', () => {
  const current = event('current');
  for (const value of [NaN, Infinity, -1, 1.5, '1800000000000', undefined]) {
    const invalid = { ...current, occurredAt: value };
    assert.throws(() => evaluateDefense([], invalid), /normalized defense event/);
    assert.deepEqual(evaluateDefense([invalid], current), []);
  }
  for (const invalid of [null, {}, { ...current, id: '' }, { ...current, actorId: undefined },
    { ...current, kind: 'unknown' }, { ...current, details: null }]) {
    assert.throws(() => evaluateDefense([], invalid));
    assert.deepEqual(evaluateDefense([invalid], current), []);
  }
  assert.throws(() => evaluateDefense(null, current), /events must be an array/);
});

test('evaluation is deterministic, accepts unordered evidence, and does not mutate inputs', () => {
  const first = Object.freeze(event('a', 'role_delete', { occurredAt: NOW - 1000 }));
  const current = Object.freeze(event('b'));
  const evidence = Object.freeze([current, first]);
  const policy = Object.freeze({ mode: 'observe' });
  const result = evaluateDefense(evidence, current, policy);
  assert.deepEqual(evaluateDefense([first, current], current, { mode: 'enforce' }), result);
  assert.equal(evidence.length, 2);
  assert.deepEqual(policy, { mode: 'observe' });
});

test('delayed current audit entries include newer evidence received within the evaluation window', () => {
  const delayed = event('delayed', 'role_delete', { occurredAt: NOW - 20_000 });
  const newer = event('newer', 'channel_delete', { occurredAt: NOW - 1000 });
  // Delivery order differs from action order: the older entry arrives second.
  const findings = evaluateDefense([newer, delayed], delayed, DEFAULT_POLICY, NOW);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].actorId, 'actor');
  assert.equal(findings[0].score, 10);
  // Without an explicit receive-time clock the original snapshot semantics stay.
  assert.deepEqual(evaluateDefense([newer, delayed], delayed), []);
});

test('delayed stale or future current entries cannot trigger sanctions from recent evidence', () => {
  const recent = [event('newer-a'), event('newer-b')];
  const stale = event('delayed', 'role_delete', { occurredAt: NOW - 60_001 });
  assert.deepEqual(evaluateDefense([...recent, stale], stale, DEFAULT_POLICY, NOW), []);
  const future = event('future', 'role_delete', { occurredAt: NOW + 1 });
  assert.deepEqual(evaluateDefense([...recent, future], future, DEFAULT_POLICY, NOW), []);
  const boundary = event('boundary', 'role_delete', { occurredAt: NOW - 60_000 });
  assert.equal(evaluateDefense([recent[0], boundary], boundary, DEFAULT_POLICY, NOW)[0].score, 10);
});

test('receive-time evaluation excludes future evidence and preserves current actor attribution', () => {
  const delayed = event('delayed', 'role_delete', { occurredAt: NOW - 20_000 });
  const future = event('future', 'channel_delete', { occurredAt: NOW + 1 });
  assert.deepEqual(evaluateDefense([future, delayed], delayed, DEFAULT_POLICY, NOW), []);
  const otherActor = [event('other-a', 'channel_delete', { actorId: 'other' }),
    event('other-b', 'role_delete', { actorId: 'other' })];
  assert.deepEqual(evaluateDefense([...otherActor, delayed], delayed, DEFAULT_POLICY, NOW), []);
});

test('malformed explicit evaluation timestamps throw instead of being coerced', () => {
  const current = event('current');
  for (const invalid of [null, NaN, Infinity, -1, NOW + 0.5, String(NOW), Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => evaluateDefense([current], current, DEFAULT_POLICY, invalid), /evaluationTime/);
  }
});
