import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {SAFE_VERIFIED_PERMISSIONS,isSafeVerifiedRole,assertVerifiedRole,validateGateRoles,memberHasQuarantineRole,assertSafeChannelRoleOverwrites} from '../src/discord/membership-policy.js';

const guild={id:'guild'};
const role=(id,permissions=0n,extra={})=>({id,editable:true,managed:false,permissions:{bitfield:permissions},...extra});

test('ordinary viewing, chat and voice permissions can be selected for verification',()=>{
  const allowed=P.ViewChannel|P.SendMessages|P.SendMessagesInThreads|P.Connect|P.Speak|P.UseApplicationCommands;
  assert.equal((allowed&~SAFE_VERIFIED_PERMISSIONS),0n);
  const verified=role('member',allowed);
  assert.equal(isSafeVerifiedRole(verified),true);assert.equal(assertVerifiedRole(guild,verified),verified);
  assert.doesNotThrow(()=>validateGateRoles(guild,role('unverified'),verified));
});
test('privileged, unknown and invite permissions are never silently granted by verification',()=>{
  for(const permission of [P.Administrator,P.ManageGuild,P.ManageRoles,P.ManageChannels,P.ManageMessages,P.ManageWebhooks,
    P.BanMembers,P.KickMembers,P.ModerateMembers,P.ViewAuditLog,P.ManageNicknames,P.CreateInstantInvite,1n<<100n]) {
    assert.equal(isSafeVerifiedRole(role('v',P.ViewChannel|permission)),false);
    assert.throws(()=>assertVerifiedRole(guild,role('v',permission)),/safe ordinary-access/);
  }
});
test('managed, default, foreign and uneditable roles are rejected',()=>{
  for(const value of [role('v',0n,{managed:true}),role('v',0n,{editable:false}),role('guild'),role('v',0n,{guild:{id:'other'}})])
    assert.throws(()=>assertVerifiedRole(guild,value),/Verified role/);
  assert.equal(isSafeVerifiedRole(role('guild',0n,{guild})),false);
  assert.equal(isSafeVerifiedRole(role('v',0n,{permissions:{bitfield:'0'}})),false);
});
test('Unverified remains empty and cannot share any configured gate/quarantine identity',()=>{
  assert.throws(()=>validateGateRoles(guild,role('u',P.ViewChannel),role('v')),/no guild permissions/);
  assert.throws(()=>validateGateRoles(guild,role('u'),role('u')),/distinct/);
  for(const quarantineRoleId of ['u','v'])
    assert.throws(()=>validateGateRoles(guild,role('u'),role('v'),{quarantineRoleId}),/Quarantined/);
});
test('live quarantine-role checks do not depend on the feature enabled switch',()=>{
  const member={roles:{cache:new Map([['q',role('q')]])}};
  assert.equal(memberHasQuarantineRole(member,{quarantine_role_id:'q',quarantine_enabled:false}),true);
  assert.equal(memberHasQuarantineRole(member,{quarantine_role_id:null}),false);
  assert.equal(memberHasQuarantineRole(null,{quarantine_role_id:'q'}),false);
});

test('ordinary channel allows and dangerous denies are permitted but unsafe allows are rejected',async()=>{
  const channels=new Map([['channel',{id:'channel',guildId:guild.id,permissionOverwrites:{cache:new Map([
    ['v',{type:0,allow:{bitfield:P.ViewChannel|P.SendMessages},deny:{bitfield:P.ManageMessages}}],
    ['u',{type:0,allow:{bitfield:0n},deny:{bitfield:P.Administrator}}],
    ['unrelated',{type:0,allow:{bitfield:P.ManageRoles},deny:{bitfield:0n}}],
  ])}}]]);
  assert.equal(await assertSafeChannelRoleOverwrites(guild,['u','v',null],{channels}),true);
  channels.get('channel').permissionOverwrites.cache.get('v').allow.bitfield=P.ManageMessages;
  await assert.rejects(assertSafeChannelRoleOverwrites(guild,['v'],{channels}),/privileged or unsupported/);
  channels.get('channel').permissionOverwrites.cache.get('v').allow.bitfield=1n<<100n;
  await assert.rejects(assertSafeChannelRoleOverwrites(guild,['v'],{channels}),/privileged or unsupported/);
});

test('channel role audits fetch fresh state unless a captured collection is supplied',async()=>{
  let reads=0;
  const target={...guild,channels:{fetch:async()=>{reads++;return new Map();}}};
  assert.equal(await assertSafeChannelRoleOverwrites(target,['v']),true);assert.equal(reads,1);
  await assertSafeChannelRoleOverwrites(target,['v'],{channels:new Map()});assert.equal(reads,1);
  await assert.rejects(assertSafeChannelRoleOverwrites({...guild,channels:{fetch:async()=>null}},['v']),/cannot be verified/);
  await assert.rejects(assertSafeChannelRoleOverwrites(guild,['v'],{channels:new Map([['bad',{guildId:'other'}]])}),/foreign/);
});
