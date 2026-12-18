import test from 'node:test';
import assert from 'node:assert/strict';
import { AuditLogEvent, PermissionFlagsBits as P } from 'discord.js';
import { normalizeAuditEntry, normalizeJoin, planContainment, roleStillMatches } from '../src/discord/defense-adapter.js';

const now = 1_800_000_000_000;
const botId = 'bot';
const role = (id, permissions, extra = {}) => ({ id, name: id, permissions: { bitfield: permissions },
  editable: true, managed: false, position: 1, ...extra });
const basicGuild = () => ({ id: 'guild', roles: { cache: new Map([
  ['admin', role('admin', P.Administrator)], ['member', role('member', P.ViewChannel)]
]) } });
const entry = extra => ({ id: '123', executorId: 'actor', targetId: 'target',
  createdTimestamp: now, action: AuditLogEvent.ChannelDelete, changes: [], ...extra });

test('audit normalization preserves authoritative executor and exact entry identity', () => {
  for (const [action, kind] of [
    [AuditLogEvent.ChannelCreate, 'channel_create'],
    [AuditLogEvent.ChannelDelete, 'channel_delete'], [AuditLogEvent.RoleDelete, 'role_delete'],
    [AuditLogEvent.MemberBanAdd, 'member_ban'], [AuditLogEvent.MemberKick, 'member_kick'],
    [AuditLogEvent.WebhookCreate, 'webhook_create'], [AuditLogEvent.BotAdd, 'bot_add']
  ]) {
    const event = normalizeAuditEntry(entry({ action }), basicGuild(), botId, now);
    assert.equal(event.kind, kind);
    assert.equal(event.id, 'audit:123');
    assert.equal(event.actorId, 'actor');
    assert.equal(event.targetId, 'target');
  }
});

test('malformed executor, stale, future and unsupported audit events are ignored', () => {
  for (const overrides of [
    { executorId: 123 }, { createdTimestamp: now - 120_001 },
    { createdTimestamp: now + 30_001 }, { createdTimestamp: NaN },
    { action: AuditLogEvent.MemberUpdate }, { id: null }
  ]) assert.equal(normalizeAuditEntry(entry(overrides), basicGuild(), botId, now), null);
});

test('own bot actions retain authoritative attribution and are explicitly marked for investigation',()=>{
  const event=normalizeAuditEntry(entry({executorId:botId}),basicGuild(),botId,now);
  assert.equal(event.kind,'channel_delete');assert.equal(event.actorId,botId);
  assert.equal(event.details.selfExecutor,true);
  const other=normalizeAuditEntry(entry({executorId:'other-bot'}),basicGuild(),botId,now);
  assert.equal(other.actorId,'other-bot');assert.equal(Object.hasOwn(other.details,'selfExecutor'),false);
});

test('unknown executors remain anonymous guild evidence without guessing an actor',()=>{
  const event=normalizeAuditEntry(entry({executorId:null}),basicGuild(),botId,now);
  assert.equal(event.actorId,null);assert.equal(event.kind,'channel_delete');
});
test('channel and gate overwrite escalation needs actual changed bits and the configured gate role',()=>{
  const guild=basicGuild();
  const base=entry({action:AuditLogEvent.ChannelOverwriteUpdate,extra:{id:'gate'},
    changes:[{key:'allow',old:'0',new:String(P.ManageChannels)}]});
  assert.equal(normalizeAuditEntry(base,guild,botId,now).kind,'permission_overwrite');
  const deny={...base,changes:[{key:'deny',old:String(P.ViewChannel),new:'0'}]};
  assert.equal(normalizeAuditEntry(deny,guild,botId,now),null);
  assert.equal(normalizeAuditEntry(deny,guild,botId,now,{unverifiedRoleId:'gate'}).kind,'gate_overwrite_removed');
  const removed={...base,action:AuditLogEvent.ChannelOverwriteDelete,changes:[]};
  assert.equal(normalizeAuditEntry(removed,guild,botId,now,{unverifiedRoleId:'other'}),null);
  assert.equal(normalizeAuditEntry(removed,guild,botId,now,{unverifiedRoleId:'gate'}).kind,'gate_overwrite_removed');
});

test('role updates count only newly added dangerous permission bits', () => {
  const event = normalizeAuditEntry(entry({ action: AuditLogEvent.RoleUpdate,
    changes: [{ key: 'permissions', old: String(P.ViewChannel), new: String(P.ViewChannel | P.Administrator) }]
  }), basicGuild(), botId, now);
  assert.equal(event.kind, 'privilege_grant');
  assert.deepEqual(event.details.roleIds, ['target']);
  assert.equal(event.details.addedPermissions, String(P.Administrator));
  for (const [old, next] of [
    [P.Administrator, P.ViewChannel], [P.ViewChannel, P.ViewChannel | P.SendMessages],
    [P.Administrator, P.Administrator | P.ViewChannel], [null, P.Administrator],
    ['not-a-bitfield', P.Administrator]
  ]) assert.equal(normalizeAuditEntry(entry({ action: AuditLogEvent.RoleUpdate,
    changes: [{ key: 'permissions', old, new: String(next) }]
  }), basicGuild(), botId, now), null);
});

test('member role updates inspect only known dangerous additions and record recipient', () => {
  const event = normalizeAuditEntry(entry({ action: AuditLogEvent.MemberRoleUpdate,
    changes: [{ key: '$add', new: [{ id: 'member' }, { id: 'admin' }, { id: 'admin' }, { id: 'unknown' }] }]
  }), basicGuild(), botId, now);
  assert.deepEqual(event.details.roleIds, ['admin']);
  assert.equal(event.details.recipientId, 'target');
  for (const changes of [
    [{ key: '$remove', new: [{ id: 'admin' }] }],
    [{ key: '$add', new: [{ id: 'member' }] }],
    [{ key: '$add', new: [{ id: 'unknown' }] }],
    [{ key: '$add', new: 'malformed' }]
  ]) assert.equal(normalizeAuditEntry(entry({ action: AuditLogEvent.MemberRoleUpdate, changes }), basicGuild(), botId, now), null);
});

test('joins carry account age and stable membership identity, while rejoins differ', () => {
  const member = { id: 'member', guild: { id: 'guild' }, joinedTimestamp: now,
    user: { createdTimestamp: now - 2 * 86_400_000, bot: false } };
  const event = normalizeJoin(member, 7, now);
  assert.equal(event.kind, 'member_join');
  assert.equal(event.details.young, true);
  assert.equal(event.details.accountAgeDays, 2);
  assert.equal(normalizeJoin(member, 7, now).id, event.id);
  assert.notEqual(normalizeJoin({ ...member, joinedTimestamp: now + 1000 }, 7, now + 1000).id, event.id);
  assert.equal(normalizeJoin({ ...member, user: { createdTimestamp: now - 7 * 86_400_000 } }, 7, now).details.young, false);
  assert.equal(normalizeJoin({ ...member, joinedTimestamp: null }, 7, now), null);
});

function containmentGuild(overrides = {}) {
  const everyone = role('guild', P.ViewChannel, { position: 0 });
  const admin = role('admin', P.Administrator, { position: 5 });
  const benign = role('benign', P.SendMessages, { position: 2 });
  const me = { id: botId, permissions: { has: permission => permission === P.ManageRoles },
    roles: { highest: { position: 10 } } };
  const member = { id: 'actor', manageable: true, roles: { cache: new Map([
    [everyone.id, everyone], [admin.id, admin], [benign.id, benign]
  ]), highest: { comparePositionTo: other => 5 - other.position } } };
  const calls = [];
  const guild = { id: 'guild', ownerId: 'owner', client: { user: { id: botId } },
    roles: { everyone, cache: new Map([[everyone.id, everyone], [admin.id, admin], [benign.id, benign]]),
      fetch: async () => { calls.push('roles'); } },
    members: {
      fetchMe: async options => { assert.equal(options.force, true); return me; },
      fetch: async options => { assert.deepEqual(options, { user: 'actor', force: true }); calls.push('member'); return member; }
    }, ...overrides };
  return { guild, me, member, admin, benign, everyone, calls };
}

test('containment plans snapshot only removable dangerous roles after fresh fetches', async () => {
  const { guild, member, calls } = containmentGuild();
  const plan = await planContainment(guild, 'actor');
  assert.equal(plan.blocked, null);
  assert.equal(plan.member, member);
  assert.deepEqual(plan.roles, [{ id: 'admin', name: 'admin', permissions: String(P.Administrator) }]);
  assert.deepEqual(calls, ['roles', 'member']);
  assert.equal(member.roles.cache.size, 3); // Planning does not change membership.
});

test('containment refuses owner, self, missing permissions and hierarchy conflicts', async () => {
  const fixture = containmentGuild();
  assert.equal((await planContainment(fixture.guild, 'owner')).blocked, 'guild_owner_cannot_be_contained');
  assert.equal((await planContainment(fixture.guild, botId)).blocked, 'self_action');
  fixture.me.permissions.has = () => false;
  assert.equal((await planContainment(fixture.guild, 'actor')).blocked, 'bot_missing_manage_roles');
  fixture.me.permissions.has = () => true;
  fixture.member.manageable = false;
  assert.equal((await planContainment(fixture.guild, 'actor')).blocked, 'actor_not_manageable');
  fixture.member.manageable = true;
  fixture.member.roles.highest.comparePositionTo = () => 0;
  assert.equal((await planContainment(fixture.guild, 'actor')).blocked, 'actor_not_below_bot');
});

test('unremovable dangerous privileges block containment instead of suggesting success', async () => {
  for (const [mutate, reason] of [
    [f => { f.everyone.permissions.bitfield |= P.ManageChannels; }, 'dangerous_everyone_permissions'],
    [f => { f.admin.managed = true; }, 'dangerous_managed_role'],
    [f => { f.admin.editable = false; }, 'dangerous_role_not_editable'],
    [f => { f.member.roles.cache.delete('admin'); }, 'no_removable_dangerous_roles']
  ]) {
    const fixture = containmentGuild(); mutate(fixture);
    const plan = await planContainment(fixture.guild, 'actor');
    assert.equal(plan.blocked, reason);
    assert.deepEqual(plan.roles, []);
  }
});

test('default @everyone mass-ping or timeout grants do not disable containment, destructive ones still do', async () => {
  for (const weak of [P.MentionEveryone, P.ModerateMembers, P.MentionEveryone | P.ModerateMembers]) {
    const fixture = containmentGuild(); fixture.everyone.permissions.bitfield |= weak;
    const plan = await planContainment(fixture.guild, 'actor');
    assert.equal(plan.blocked, null, String(weak));
    assert.deepEqual(plan.roles.map(item => item.id), ['admin']);
  }
  for (const strong of [P.Administrator, P.ManageGuild, P.ManageRoles, P.ManageChannels, P.ManageWebhooks, P.BanMembers, P.KickMembers]) {
    const fixture = containmentGuild(); fixture.everyone.permissions.bitfield |= strong;
    assert.equal((await planContainment(fixture.guild, 'actor')).blocked, 'dangerous_everyone_permissions', String(strong));
  }
});

test('restore comparison accepts renames but rejects changed ID, privileges and malformed snapshots', () => {
  const snapshot = { id: 'admin', name: 'old name', permissions: String(P.Administrator) };
  assert.equal(roleStillMatches(role('admin', P.Administrator, { name: 'new name' }), snapshot), true);
  assert.equal(roleStillMatches(role('replacement', P.Administrator), snapshot), false);
  assert.equal(roleStillMatches(role('admin', P.Administrator | P.ManageGuild), snapshot), false);
  assert.equal(roleStillMatches(role('admin', P.Administrator), { ...snapshot, permissions: null }), false);
  assert.equal(roleStillMatches(null, snapshot), false);
});
