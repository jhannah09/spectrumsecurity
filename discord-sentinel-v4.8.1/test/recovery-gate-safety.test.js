import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {PermissionFlagsBits as P} from 'discord.js';
import {buildRestorePlan} from '../src/recovery/plan.js';
import {
  preserveMembershipSafety,assertMembershipRestoreSafety,readMembershipSettings,
  UNVERIFIED_DENY,QUARANTINE_DENY
} from '../src/recovery/gate-safety.js';

const id={guild:'123456789012345678',owner:'223456789012345678',verified:'323456789012345678',
  unverified:'423456789012345678',quarantine:'523456789012345678',general:'623456789012345678',
  verificationInfo:'723456789012345678',quarantineInfo:'823456789012345678',other:'923456789012345678',
  newUnverified:'133456789012345678',newQuarantine:'143456789012345678',newGeneral:'153456789012345678',
  newVerificationInfo:'163456789012345678',newQuarantineInfo:'173456789012345678',newVerified:'183456789012345678'};
const now=1_800_000_100_000;
const settings=()=>({enabled:1,unverified_role_id:id.unverified,verified_role_id:id.verified,
  verification_channel_id:id.verificationInfo,quarantine_enabled:1,quarantine_role_id:id.quarantine,
  quarantine_channel_id:id.quarantineInfo});
const role=(roleId,permissions='0')=>({id:roleId,name:roleId,permissions:String(permissions),
  managed:false,everyone:roleId===id.guild,position:roleId===id.guild?0:2});
const current=()=>({roles:[role(id.guild),role(id.verified),role(id.unverified),role(id.quarantine)]});
const overwrite=(roleId,allow=0n,deny=0n,type=0)=>({id:roleId,type,allow:String(allow),deny:String(deny)});
function channelAction(channelId=id.general,overwrites=[]) {
  return {id:randomUUID(),kind:'channel_create',objectType:'channel',oldId:channelId,status:'planned',
    before:null,after:{type:0,name:'historical-channel',parentId:null,permissionOverwrites:overwrites},deps:[],dangerous:false};
}
function roleAction(roleId,permissions='0') {
  return {id:randomUUID(),kind:'role_create',objectType:'role',oldId:roleId,status:'planned',
    before:null,after:{name:'Historical role',color:0,hoist:false,mentionable:false,permissions:String(permissions)},deps:[],dangerous:true};
}
const planOf=(actions,mappings=[])=>({version:1,guildId:id.guild,createdAt:now,expiresAt:now+3_600_000,
  options:{allowPrivileged:true,allowMemberOverwrites:true},actions,mappings,warnings:[]});
const getOverwrite=(action,roleId)=>action.after.permissionOverwrites.find(row=>row.type===0&&row.id===roleId);
const existing=(kind,oldId,newId=oldId)=>({kind,oldId,newId,status:oldId===newId?'existing':'created'});
function resolvedAfter(action,mappings) {
  const result=structuredClone(action.after);
  result.permissionOverwrites=result.permissionOverwrites.map(row=>({...row,
    id:row.type===0?(mappings.find(map=>map.kind==='role'&&map.oldId===row.id)?.newId||row.id):row.id}));
  return result;
}

test('a snapshot predating the gate gains current isolation overwrites and durable role dependencies',()=>{
  const saved={version:1,guildId:id.guild,capturedBy:id.owner,createdAt:now-100_000,guild:{name:'Before gate'},
    roles:[role(id.guild),role(id.verified)],channels:[{id:id.general,type:0,name:'general',position:0,
      permissionOverwrites:[overwrite(id.guild,P.ViewChannel)]}],warnings:[],excluded:[]};
  const live={...structuredClone(saved),createdAt:now,roles:current().roles,channels:[]};
  const plan=buildRestorePlan(saved,live,{},now),original=structuredClone(saved);
  preserveMembershipSafety(plan,live,settings());
  const action=plan.actions.find(row=>row.oldId===id.general);
  assert.equal(action.status,'planned');
  assert.equal(BigInt(getOverwrite(action,id.unverified).deny)&UNVERIFIED_DENY,UNVERIFIED_DENY);
  assert.equal(BigInt(getOverwrite(action,id.quarantine).deny)&QUARANTINE_DENY,QUARANTINE_DENY);
  for(const roleId of [id.unverified,id.quarantine]) {
    assert.deepEqual(plan.mappings.find(row=>row.kind==='role'&&row.oldId===roleId),existing('role',roleId));
    assert.ok(action.deps.some(row=>row.kind==='role'&&row.oldId===roleId));
  }
  assert.ok(plan.warnings.some(value=>/historical snapshot/.test(value)));
  assert.deepEqual(saved,original,'the historical evidence must remain unchanged');
});

test('the overlay preserves existing denies, clears conflicting allows, and keeps dependencies unique',()=>{
  const action=channelAction(id.general,[overwrite(id.unverified,P.ViewChannel|P.EmbedLinks,P.AttachFiles),
    overwrite(id.quarantine,P.ViewChannel|P.ReadMessageHistory,P.ManageChannels)]);
  action.deps.push({kind:'role',oldId:id.unverified});
  const plan=planOf([action]);
  preserveMembershipSafety(plan,current(),settings());
  preserveMembershipSafety(plan,current(),settings());
  assert.equal(getOverwrite(action,id.unverified).allow,String(P.EmbedLinks));
  assert.equal(BigInt(getOverwrite(action,id.unverified).deny),UNVERIFIED_DENY|P.AttachFiles);
  assert.equal(getOverwrite(action,id.quarantine).allow,'0');
  assert.equal(BigInt(getOverwrite(action,id.quarantine).deny),QUARANTINE_DENY|P.ManageChannels);
  for(const roleId of [id.unverified,id.quarantine]) {
    assert.equal(action.deps.filter(row=>row.kind==='role'&&row.oldId===roleId).length,1);
    assert.equal(plan.mappings.filter(row=>row.kind==='role'&&row.oldId===roleId).length,1);
    assert.equal(action.after.permissionOverwrites.filter(row=>row.type===0&&row.id===roleId).length,1);
  }
});

test('only the configured verification channel is exempt and quarantine-info requires its dedicated setup',()=>{
  const verify=channelAction(id.verificationInfo),quarantine=channelAction(id.quarantineInfo),unrelated=channelAction(id.other);
  unrelated.after.name='quarantine-info';
  const plan=planOf([verify,quarantine,unrelated]);
  preserveMembershipSafety(plan,current(),settings());
  assert.equal(getOverwrite(verify,id.unverified),undefined);
  assert.equal(BigInt(getOverwrite(verify,id.quarantine).deny),QUARANTINE_DENY);
  assert.equal(quarantine.status,'blocked');assert.match(quarantine.reason,/quarantine.*setup|dedicated|quarantine-info/i);
  assert.equal(BigInt(getOverwrite(unrelated,id.unverified).deny),UNVERIFIED_DENY);
  assert.equal(BigInt(getOverwrite(unrelated,id.quarantine).deny),QUARANTINE_DENY);
});

test('disabled layers do not invent restrictions and existing blocked actions stay blocked',()=>{
  const action=channelAction(),blocked=channelAction(id.other);blocked.status='blocked';blocked.reason='Audit policy';
  const plan=planOf([action,blocked]);
  preserveMembershipSafety(plan,current(),{...settings(),enabled:0,quarantine_enabled:0});
  assert.deepEqual(action.after.permissionOverwrites,[]);assert.deepEqual(action.deps,[]);
  assert.equal(blocked.reason,'Audit policy');assert.deepEqual(blocked.after.permissionOverwrites,[]);
  assert.equal(preserveMembershipSafety(plan,current(),null),plan);
});

test('an unavailable current restriction role blocks channel recovery instead of dropping isolation',()=>{
  const action=channelAction(),live=current();live.roles=live.roles.filter(row=>row.id!==id.unverified);
  preserveMembershipSafety(planOf([action]),live,settings());
  assert.equal(action.status,'blocked');assert.match(action.reason,/restriction role is unavailable/);
  assert.deepEqual(action.after.permissionOverwrites,[]);
});

test('an unresolved isolation role requires an actually planned role creation dependency',()=>{
  for(const status of ['blocked','skipped']) {
    const action=channelAction(),create=roleAction(id.unverified);create.status=status;
    const plan=planOf([create,action],[{kind:'role',oldId:id.unverified,newId:null,status:'unresolved'}]);
    preserveMembershipSafety(plan,current(),settings());
    assert.equal(action.status,'blocked');assert.match(action.reason,/unresolved dependency/);
  }
  const action=channelAction(),create=roleAction(id.unverified);
  const plan=planOf([create,action],[{kind:'role',oldId:id.unverified,newId:null,status:'unresolved'}]);
  preserveMembershipSafety(plan,current(),settings());
  assert.equal(create.status,'planned');assert.equal(action.status,'planned');
  assert.ok(action.deps.some(row=>row.kind==='role'&&row.oldId===id.unverified));
  assert.equal(plan.mappings.find(row=>row.oldId===id.unverified).newId,null);
});

test('privileged approval cannot grant any guild permissions to the isolation roles',()=>{
  for(const roleId of [id.unverified,id.quarantine]) for(const permissions of [P.ViewChannel,P.Administrator,1n<<63n]) {
    const action=roleAction(roleId,permissions),plan=planOf([action]);
    preserveMembershipSafety(plan,current(),settings());
    assert.equal(plan.options.allowPrivileged,true);assert.equal(action.status,'blocked');
    assert.match(action.reason,/Unverified or Quarantined/);
  }
});

test('the Verified reward can retain ordinary access but cannot become a privileged or unknown role',()=>{
  const safe=roleAction(id.verified,P.ViewChannel|P.SendMessages|P.Connect);
  preserveMembershipSafety(planOf([safe]),current(),settings());assert.equal(safe.status,'planned');
  for(const permissions of [P.Administrator,P.ManageRoles,P.BanMembers,1n<<63n]) {
    const action=roleAction(id.verified,permissions);
    preserveMembershipSafety(planOf([action]),current(),settings());
    assert.equal(action.status,'blocked');assert.match(action.reason,/verification reward role/);
  }
});

test('privileged channel grants to any membership-control role stay blocked despite explicit privilege approval',()=>{
  for(const roleId of [id.unverified,id.verified,id.quarantine]) for(const allow of [P.ManageChannels,P.ManageRoles,1n<<63n]) {
    const action=channelAction(id.general,[overwrite(roleId,allow)]),plan=planOf([action]);
    preserveMembershipSafety(plan,current(),settings());
    assert.equal(action.status,'blocked');assert.match(action.reason,/privileged channel grants/);
  }
  const action=channelAction(id.general,[overwrite(id.verified,P.ViewChannel|P.SendMessages)]);
  preserveMembershipSafety(planOf([action]),current(),settings());
  assert.equal(action.status,'planned');assert.equal(getOverwrite(action,id.verified).allow,String(P.ViewChannel|P.SendMessages));
});

test('runtime validation resolves recreated role IDs and accepts the reviewed deny masks',()=>{
  const action=channelAction(),plan=planOf([action]);preserveMembershipSafety(plan,current(),settings());
  const mappings=[existing('role',id.unverified,id.newUnverified),existing('role',id.quarantine,id.newQuarantine),
    existing('channel',id.general,id.newGeneral)];
  const after=resolvedAfter(action,mappings);
  assert.doesNotThrow(()=>assertMembershipRestoreSafety(action,settings(),{mappings},after));
  assert.throws(()=>assertMembershipRestoreSafety(action,settings(),{mappings},action.after),/changed after planning/);
  const stale=structuredClone(after);stale.permissionOverwrites.find(row=>row.id===id.newQuarantine).deny='0';
  assert.throws(()=>assertMembershipRestoreSafety(action,settings(),{mappings},stale),/weakening isolation/);
});

test('runtime verification exemption follows authenticated mappings while quarantine-info remains blocked',()=>{
  const verify=channelAction(id.verificationInfo),quarantine=channelAction(id.quarantineInfo),plan=planOf([verify,quarantine]);
  preserveMembershipSafety(plan,current(),settings());
  const mappings=[existing('role',id.unverified,id.newUnverified),existing('role',id.quarantine,id.newQuarantine),
    existing('channel',id.verificationInfo,id.newVerificationInfo),existing('channel',id.quarantineInfo,id.newQuarantineInfo)];
  assert.doesNotThrow(()=>assertMembershipRestoreSafety(verify,settings(),{mappings},resolvedAfter(verify,mappings)));
  assert.throws(()=>assertMembershipRestoreSafety(quarantine,settings(),{mappings},resolvedAfter(quarantine,mappings)),
    /quarantine.*setup|dedicated|quarantine-info/i);
  const repaired={...settings(),quarantine_channel_id:id.newQuarantineInfo};
  assert.throws(()=>assertMembershipRestoreSafety(quarantine,repaired,{mappings},resolvedAfter(quarantine,mappings)),
    /quarantine.*setup|dedicated|quarantine-info/i);
  const impostor=channelAction(id.other);impostor.after=structuredClone(verify.after);impostor.after.name='verification';
  assert.throws(()=>assertMembershipRestoreSafety(impostor,settings(),{mappings},resolvedAfter(impostor,mappings)),/changed after planning/);
});

test('runtime critical role and channel protection follows remapped IDs after configuration repair',()=>{
  const mappings=[existing('role',id.unverified,id.newUnverified),existing('role',id.quarantine,id.newQuarantine),
    existing('role',id.verified,id.newVerified)];
  const repaired={...settings(),unverified_role_id:id.newUnverified,quarantine_role_id:id.newQuarantine,verified_role_id:id.newVerified};
  for(const roleId of [id.unverified,id.quarantine]) {
    const action=roleAction(roleId,P.ViewChannel);
    assert.throws(()=>assertMembershipRestoreSafety(action,repaired,{mappings},action.after),/Unverified or Quarantined/);
  }
  const verified=roleAction(id.verified,P.ManageRoles);
  assert.throws(()=>assertMembershipRestoreSafety(verified,repaired,{mappings},verified.after),/verification reward role/);
  const channel=channelAction(id.general,[overwrite(id.newVerified,P.ManageChannels)]);
  assert.throws(()=>assertMembershipRestoreSafety(channel,repaired,{mappings},channel.after),/privileged channel grants/);
});

test('a changed role selection, newly enabled layer, or moved exception invalidates the reviewed channel state',()=>{
  const action=channelAction(),plan=planOf([action]);preserveMembershipSafety(plan,current(),settings());
  const record={mappings:plan.mappings};
  assert.throws(()=>assertMembershipRestoreSafety(action,{...settings(),unverified_role_id:id.other},record,action.after),/new dry run/);
  const beforeEnable=channelAction(),partial=planOf([beforeEnable]);
  preserveMembershipSafety(partial,current(),{...settings(),quarantine_enabled:0});
  assert.throws(()=>assertMembershipRestoreSafety(beforeEnable,settings(),{mappings:partial.mappings},beforeEnable.after),/new dry run/);
  const oldException=channelAction(id.verificationInfo),exceptionPlan=planOf([oldException]);
  preserveMembershipSafety(exceptionPlan,current(),settings());
  assert.throws(()=>assertMembershipRestoreSafety(oldException,{...settings(),verification_channel_id:id.other},
    {mappings:exceptionPlan.mappings},oldException.after),/new dry run/);
});

test('a member overwrite cannot substitute for the required role deny and conflicting allows are rejected',()=>{
  const action=channelAction(),plan=planOf([action]);preserveMembershipSafety(plan,current(),settings());
  const after=structuredClone(action.after);getOverwrite({after},id.unverified).type=1;
  assert.throws(()=>assertMembershipRestoreSafety(action,settings(),{mappings:plan.mappings},after),/changed after planning/);
  const conflicting=structuredClone(action.after);getOverwrite({after:conflicting},id.quarantine).allow=String(P.ViewChannel);
  assert.throws(()=>assertMembershipRestoreSafety(action,settings(),{mappings:plan.mappings},conflicting),/changed after planning/);
});

test('runtime critical-role validation does not depend on recovery privilege approval',()=>{
  for(const [roleId,permissions] of [[id.unverified,P.SendMessages],[id.quarantine,P.Administrator],[id.verified,P.ManageGuild]]) {
    const action=roleAction(roleId,permissions);
    assert.throws(()=>assertMembershipRestoreSafety(action,settings(),{mappings:[]},action.after),/Recovery cannot/);
  }
  assert.doesNotThrow(()=>assertMembershipRestoreSafety(roleAction(id.verified,P.SendMessages),settings(),{mappings:[]},
    roleAction(id.verified,P.SendMessages).after));
  assert.doesNotThrow(()=>assertMembershipRestoreSafety(channelAction(),null,{mappings:[]},channelAction().after));
});

test('fresh critical-role permissions are checked even when the restored object is a channel',()=>{
  const action=channelAction(),plan=planOf([action]);preserveMembershipSafety(plan,current(),settings());
  const record={mappings:plan.mappings};
  assert.doesNotThrow(()=>assertMembershipRestoreSafety(action,settings(),record,action.after,current()));
  for(const roleId of [id.unverified,id.quarantine]) {
    const live=current();live.roles.find(row=>row.id===roleId).permissions=String(P.Administrator);
    assert.throws(()=>assertMembershipRestoreSafety(action,settings(),record,action.after,live),
      /role|permissions|powers|isolation/i);
  }
  const privilegedReward=current();privilegedReward.roles.find(row=>row.id===id.verified).permissions=String(P.ManageRoles);
  assert.throws(()=>assertMembershipRestoreSafety(action,settings(),record,action.after,privilegedReward),
    /role|permissions|privileged/i);
  const ordinaryReward=current();ordinaryReward.roles.find(row=>row.id===id.verified).permissions=String(P.ViewChannel|P.SendMessages);
  assert.doesNotThrow(()=>assertMembershipRestoreSafety(action,settings(),record,action.after,ordinaryReward));
});

test('missing and recreated restriction roles are validated by their current mapped identities',()=>{
  const action=channelAction(),plan=planOf([action]);preserveMembershipSafety(plan,current(),settings());
  const missing=current();missing.roles=missing.roles.filter(row=>row.id!==id.quarantine);
  assert.throws(()=>assertMembershipRestoreSafety(action,settings(),{mappings:plan.mappings},action.after,missing),
    /role|unavailable|missing/i);
  const mappings=[existing('role',id.unverified,id.newUnverified),existing('role',id.quarantine,id.newQuarantine),
    existing('channel',id.general,id.newGeneral)];
  const live=current();live.roles.find(row=>row.id===id.unverified).id=id.newUnverified;
  live.roles.find(row=>row.id===id.quarantine).id=id.newQuarantine;
  const after=resolvedAfter(action,mappings);
  assert.doesNotThrow(()=>assertMembershipRestoreSafety(action,settings(),{mappings},after,live));
  live.roles.find(row=>row.id===id.newQuarantine).permissions=String(P.Administrator);
  assert.throws(()=>assertMembershipRestoreSafety(action,settings(),{mappings},after,live),/role|permissions|powers|isolation/i);
});

test('an enabled membership layer without a configured restriction role fails closed',()=>{
  for(const field of ['unverified_role_id','quarantine_role_id']) {
    const incomplete={...settings(),[field]:null},action=channelAction(),plan=planOf([action]);
    preserveMembershipSafety(plan,current(),incomplete);
    assert.equal(action.status,'blocked');assert.match(action.reason,/role|configuration|incomplete/i);
    assert.throws(()=>assertMembershipRestoreSafety(channelAction(),incomplete,{mappings:[]},
      channelAction().after,current()),/role|configuration|incomplete/i);
  }
});

test('settings reads are explicitly scoped to one guild and missing configuration remains absent',async()=>{
  const calls=[],value=settings(),db={execute:async(sql,args)=>{calls.push({sql,args});return [[value],[]];}};
  assert.deepEqual(await readMembershipSettings(db,id.guild),value);
  assert.match(calls[0].sql,/FROM guild_security WHERE guild_id=\?/);
  assert.deepEqual(calls[0].args,[id.guild]);
  assert.equal(await readMembershipSettings({execute:async()=>[[],[]]},id.guild),null);
});
