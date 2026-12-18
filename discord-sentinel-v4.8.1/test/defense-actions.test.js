import test from 'node:test';
import assert from 'node:assert/strict';
import { PermissionFlagsBits as P } from 'discord.js';
import { applyRoleActions, restoreAction } from '../src/discord/defense.js';
import { planRoleActions } from '../src/defense-store.js';

const membershipMs = 1_800_000_000_000;
const incident = { id: 'incident', guildId: 'guild', actorId: 'actor' };

function actionFixture() {
  const calls = [];
  const role = { id: 'admin', name: 'admin', permissions: { bitfield: P.Administrator },
    editable: true, managed: false };
  const member = { joinedTimestamp: membershipMs,
    roles: { remove: async id => { calls.push(`remove:${id}`); } } };
  const snapshot = { id: role.id, name: role.name, permissions: String(P.Administrator), membershipMs };
  const guild = { id: 'guild', roles: { cache: new Map([[role.id, role]]) } };
  const action = { id: 'action', role_id: role.id, status: 'planned', snapshot };
  const services = {
    planContainment: async () => ({ member, roles: [snapshot], blocked: null }),
    actionState: async (id, state) => { calls.push(`state:${id}:${state}`); }
  };
  return { calls, role, member, guild, action, services };
}

test('a confirmed journal transition to running precedes role removal', async () => {
  const f = actionFixture();
  f.services.actionState = async (id, state) => {
    await new Promise(resolve => setImmediate(resolve));
    f.calls.push(`state:${id}:${state}`);
  };
  await applyRoleActions(f.guild, incident, [f.action], {}, f.services);
  assert.deepEqual(f.calls, ['state:action:running', 'remove:admin', 'state:action:applied']);
});

test('running, review and already-applied actions are never retried after restart', async () => {
  const f = actionFixture();
  f.services.planContainment = async () => { throw new Error('Must not plan a previously attempted action'); };
  await applyRoleActions(f.guild, incident,
    ['running', 'review', 'applied', 'restoring', 'restored'].map(status => ({ ...f.action, status })), {}, f.services);
  assert.deepEqual(f.calls, []);
});

test('failed durable running transition prevents the Discord mutation', async t => {
  t.mock.method(console, 'log', () => {});
  const f = actionFixture();
  f.services.actionState = async (id, state) => {
    f.calls.push(`state:${id}:${state}`);
    if (state === 'running') throw new Error('DB unavailable before mutation');
  };
  await applyRoleActions(f.guild, incident, [f.action], {}, f.services);
  assert.deepEqual(f.calls, ['state:action:running', 'state:action:review']);
});

test('an ambiguous Discord failure becomes review and is not automatically repeated', async t => {
  t.mock.method(console, 'log', () => {});
  const f = actionFixture();
  f.member.roles.remove = async () => { f.calls.push('remove:uncertain'); throw new Error('Connection dropped after request'); };
  await applyRoleActions(f.guild, incident, [f.action], {}, f.services);
  assert.deepEqual(f.calls, ['state:action:running', 'remove:uncertain', 'state:action:review']);
  f.calls.length = 0;
  await applyRoleActions(f.guild, incident, [{ ...f.action, status: 'review' }], {}, f.services);
  assert.deepEqual(f.calls, []);
});

test('fresh hierarchy rejection, changed permissions and rejoin prevent planned removal', async t => {
  t.mock.method(console, 'log', () => {});
  for (const mutate of [
    f => { f.services.planContainment = async () => ({ blocked: 'actor_not_below_bot' }); },
    f => { f.role.permissions.bitfield |= P.ManageGuild; },
    f => { f.member.joinedTimestamp += 1000; }
  ]) {
    const f = actionFixture(); mutate(f);
    await applyRoleActions(f.guild, incident, [f.action], {}, f.services);
    assert.deepEqual(f.calls, ['state:action:review']);
  }
});

test('a bounded role plan commits every snapshot before returning executable actions', async () => {
  const calls = [], rows = [];
  const db = {
    beginTransaction: async () => { calls.push('begin'); },
    commit: async () => { calls.push('commit'); },
    rollback: async () => { calls.push('rollback'); },
    execute: async (sql, params) => {
      if (sql.startsWith('INSERT')) {
        calls.push('insert');
        rows.push({ id: params[0], role_id: params[4], snapshot: params[5], status: 'planned' });
        return [{ affectedRows: 1 }];
      }
      assert.equal(calls.at(-1), 'commit');
      assert.match(sql, /^SELECT/);
      calls.push('read');
      return [rows];
    }
  };
  const snapshots = ['one', 'two'].map(id => ({ id, permissions: String(P.Administrator), membershipMs }));
  const actions = await planRoleActions(incident, snapshots, db);
  assert.deepEqual(calls, ['begin', 'insert', 'insert', 'commit', 'read']);
  assert.deepEqual(actions.map(a => a.snapshot), snapshots);
  calls.length = 0;
  await assert.rejects(planRoleActions(incident, Array.from({ length: 26 }, () => snapshots[0]), db), /Too many privileged roles/);
  assert.deepEqual(calls, []);
});

function restoreFixture() {
  const calls = [];
  const snapshot = { id: 'admin', name: 'admin', permissions: String(P.Administrator),
    membershipMs, remainingRoleIds: ['guild', 'member'] };
  const action = { id: 'action', incident_id: 'incident', guild_id: 'guild', actor_id: 'actor',
    role_id: 'admin', status: 'applied', incident_status: 'resolved', snapshot: JSON.stringify(snapshot) };
  const role = { id: 'admin', editable: true, managed: false, permissions: { bitfield: P.Administrator } };
  const member = { id: 'actor', manageable: true, joinedTimestamp: membershipMs,
    roles: { highest: { comparePositionTo: () => -1 }, cache: new Map([['guild', {}], ['member', {}]]),
      add: async id => { calls.push(`add:${id}`); } } };
  const me = { permissions: { has: () => true }, roles: { highest: {} } };
  const guild = { id: 'guild',
    roles: { cache: new Map([['admin', role]]), fetch: async () => {} },
    members: { fetch: async options => { assert.equal(options.force, true); return member; }, fetchMe: async () => me } };
  const siblingActions = [action];
  const db = { execute: async (sql, params) => {
    if (sql.startsWith('SELECT a.*')) return [[action]];
    if (sql.startsWith('SELECT status FROM quarantined_members')) return [[]];
    if (sql.startsWith('SELECT quarantine_role_id')) return [[]];
    if (sql.startsWith('SELECT * FROM defense_actions')) return [siblingActions];
    assert.match(sql, /^UPDATE defense_actions/);
    calls.push(`state:${params[0]}`);
    return [{ affectedRows: 1 }];
  } };
  return { calls, snapshot, action, role, member, me, guild, db, siblingActions };
}

test('restore journals restoring before adding a saved role to the unchanged membership', async () => {
  const f = restoreFixture();
  assert.match(await restoreAction(f.guild, 'action', f.db), /^Role restored/);
  assert.deepEqual(f.calls, ['state:restoring', 'add:admin', 'state:restored']);
});
test('active quarantine prevents privileged recovery until the owner releases it',async()=>{
  const f=restoreFixture(),execute=f.db.execute;
  f.db.execute=async(sql,params)=>sql.startsWith('SELECT status FROM quarantined_members')?[[{status:'active'}]]:execute(sql,params);
  assert.match(await restoreAction(f.guild,'action',f.db),/quarantine before restoring/);
  assert.deepEqual(f.calls,[]);
});

test('restore refuses open incidents, uncertain removals and modified member roles', async () => {
  for (const [mutate, message] of [
    [f => { f.action.incident_status = 'open'; }, /Resolve the incident/],
    [f => { f.action.status = 'running'; }, /only confirmed applied removals/],
    [f => { f.member.roles.cache.set('another-role', {}); }, /Member roles changed/],
    [f => { f.member.joinedTimestamp++; }, /Membership changed/],
    [f => { f.role.permissions.bitfield |= P.ManageChannels; }, /Role permissions or hierarchy changed/],
    [f => { f.role.managed = true; }, /Role permissions or hierarchy changed/],
    [f => { f.member.roles.highest.comparePositionTo = () => 0; }, /Role permissions or hierarchy changed/]
  ]) {
    const f = restoreFixture(); mutate(f);
    assert.match(await restoreAction(f.guild, 'action', f.db), message);
    assert.deepEqual(f.calls, []);
  }
});

test('restore allows a prior confirmed restoration from the same incident', async () => {
  const f = restoreFixture();
  f.siblingActions.push({ role_id: 'other-admin', status: 'restored', snapshot: '{}' });
  f.member.roles.cache.set('other-admin', {});
  assert.match(await restoreAction(f.guild, 'action', f.db), /^Role restored/);
  assert.deepEqual(f.calls, ['state:restoring', 'add:admin', 'state:restored']);
});

test('ambiguous restore failures are journaled for manual review', async () => {
  const f = restoreFixture();
  f.member.roles.add = async () => { f.calls.push('add:uncertain'); throw new Error('Network failure'); };
  await assert.rejects(restoreAction(f.guild, 'action', f.db), /Network failure/);
  assert.deepEqual(f.calls, ['state:restoring', 'add:uncertain', 'state:review']);
});
