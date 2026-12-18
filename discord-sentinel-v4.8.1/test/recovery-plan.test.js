import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {buildRestorePlan,roleState,channelState,guildState,fingerprint} from '../src/recovery/plan.js';

const guildId='123456789012345678',actorId='223456789012345678',roleId='323456789012345678';
const categoryId='423456789012345678',channelId='523456789012345678',memberId='623456789012345678';
const managedId='723456789012345678',extraRoleId='823456789012345678';
const now=1_800_000_100_000;
function fixture() {
  return {version:1,guildId,capturedBy:actorId,createdAt:now-100_000,guild:{name:'Snapshot guild'},
    roles:[{id:guildId,name:'@everyone',permissions:'0',managed:false,everyone:true,position:0},
      {id:roleId,name:'Verified',permissions:'0',managed:false,everyone:false,position:2}],
    channels:[{id:categoryId,type:4,name:'Private',position:0,permissionOverwrites:[]},
      {id:channelId,type:0,name:'general',position:1,parentId:categoryId,permissionOverwrites:[
        {id:guildId,type:0,allow:'0',deny:String(P.ViewChannel)},
        {id:roleId,type:0,allow:String(P.ViewChannel),deny:'0'}]}],
    warnings:['Configuration reads are not atomic across Discord APIs'],excluded:['Message history','Assets and integrations']};
}
const clone=value=>structuredClone(value);
const currentEmpty=()=>{const value=fixture();value.roles=value.roles.slice(0,1);value.channels=[];value.createdAt=now;return value;};
const action=(plan,id)=>plan.actions.find(item=>item.oldId===id&&item.objectType!=='guild');

test('missing-object planning orders roles before categories and children and preserves explicit dependencies',()=>{
  const plan=buildRestorePlan(fixture(),currentEmpty(),{},now);
  assert.equal(plan.options.mode,'missing');assert.equal(plan.expiresAt,now+3_600_000);
  assert.deepEqual(plan.actions.filter(item=>item.status==='planned').map(item=>item.kind),['role_create','channel_create','channel_create']);
  assert.equal(plan.actions.filter(item=>item.status==='planned').at(-1).oldId,channelId);
  assert.deepEqual(action(plan,channelId).deps,[{kind:'channel',oldId:categoryId},{kind:'role',oldId:guildId},{kind:'role',oldId:roleId}]);
  assert.deepEqual(plan.mappings.find(item=>item.oldId===guildId),{kind:'role',oldId:guildId,newId:guildId,status:'existing'});
  assert.equal(plan.mappings.find(item=>item.oldId===roleId).status,'unresolved');
  assert.ok(plan.unsupported.some(value=>value.includes('position')));
  assert.ok(plan.actions.every(item=>!item.kind.includes('delete')));
});

test('missing mode preserves existing drift and never adopts another object by name',()=>{
  const saved=fixture(),current=clone(saved);current.roles[1].name='Updated role';current.channels[1].name='updated';
  let plan=buildRestorePlan(saved,current,{},now);
  assert.ok(plan.actions.every(item=>item.status==='skipped'));
  assert.match(action(plan,roleId).reason,/Existing object preserved/);
  current.channels=[];current.roles[1].id=extraRoleId;current.roles[1].name='Verified';
  plan=buildRestorePlan(saved,current,{scope:'roles'},now);
  assert.equal(action(plan,roleId).kind,'role_create');
  assert.equal(plan.mappings.find(item=>item.oldId===roleId).newId,null);
});

test('selective rollback changes only the explicit objects and requires a bounded ID selection',()=>{
  const saved=fixture(),current=clone(saved);current.channels[1].name='changed';current.roles[1].color=5;
  const plan=buildRestorePlan(saved,current,{mode:'rollback',scope:'channels',ids:[channelId]},now);
  assert.equal(plan.actions.length,1);assert.equal(plan.actions[0].oldId,channelId);assert.equal(plan.actions[0].status,'planned');
  assert.equal(plan.actions[0].before.name,'changed');assert.equal(plan.actions[0].after.name,'general');
  for(const options of [{mode:'rollback'},{mode:'rollback',ids:[]},{ids:[roleId,roleId]},
    {scope:'roles',ids:[channelId]},{ids:['bad']},{mode:'erase'},{unknown:true},{allowPrivileged:'true'}])
    assert.throws(()=>buildRestorePlan(saved,current,options,now));
  const getter={};Object.defineProperty(getter,'scope',{enumerable:true,get(){throw new Error('Getter must not run');}});
  assert.throws(()=>buildRestorePlan(saved,current,getter,now),/data values/);
});

test('restoring a new dangerous role blocks both the grant and dependent channels unless explicitly approved',()=>{
  const saved=fixture();saved.roles[1].permissions=String(P.Administrator);
  let plan=buildRestorePlan(saved,currentEmpty(),{},now);
  assert.equal(action(plan,roleId).status,'blocked');assert.equal(action(plan,roleId).dangerous,true);
  assert.equal(action(plan,channelId).status,'blocked');assert.match(action(plan,channelId).reason,/Unresolved role dependency/);
  plan=buildRestorePlan(saved,currentEmpty(),{allowPrivileged:true},now);
  assert.equal(action(plan,roleId).status,'planned');assert.equal(action(plan,channelId).status,'planned');
});

test('dangerous permission comparison permits removing privileges and unchanged privileges during a label rollback',()=>{
  const saved=fixture(),current=clone(saved);current.roles[1].permissions=String(P.Administrator);
  let plan=buildRestorePlan(saved,current,{mode:'rollback',scope:'roles',ids:[roleId]},now);
  assert.equal(action(plan,roleId).status,'planned');assert.equal(action(plan,roleId).dangerous,false);
  saved.roles[1].permissions=String(P.Administrator);current.roles[1].name='Renamed';
  plan=buildRestorePlan(saved,current,{mode:'rollback',scope:'roles',ids:[roleId]},now);
  assert.equal(action(plan,roleId).status,'planned');assert.equal(action(plan,roleId).dangerous,false);
  current.roles[1].permissions='0';
  plan=buildRestorePlan(saved,current,{mode:'rollback',scope:'roles',ids:[roleId]},now);
  assert.equal(action(plan,roleId).status,'blocked');
});

test('managed and everyone roles are only mapped, and missing managed dependencies are reported',()=>{
  const saved=fixture();saved.roles[0].permissions=String(P.Administrator);
  saved.roles.push({id:managedId,name:'Integration',permissions:'0',managed:true,everyone:false,position:5});
  saved.channels[1].permissionOverwrites.push({id:managedId,type:0,allow:String(P.ViewChannel),deny:'0'});
  const plan=buildRestorePlan(saved,currentEmpty(),{allowPrivileged:true},now);
  assert.equal(action(plan,guildId).status,'skipped');assert.equal(action(plan,managedId).status,'skipped');
  assert.equal(plan.mappings.find(item=>item.oldId===managedId).newId,null);
  assert.equal(action(plan,channelId).status,'blocked');
  assert.match(action(plan,managedId).reason,/cannot be recreated/);
});

test('a missing unselected parent blocks a selected child instead of creating outside the selection',()=>{
  const saved=fixture(),current=currentEmpty();current.roles.push(clone(saved.roles[1]));
  const plan=buildRestorePlan(saved,current,{mode:'rollback',scope:'channels',ids:[channelId]},now);
  assert.equal(plan.actions.length,1);assert.equal(plan.actions[0].status,'blocked');
  assert.match(plan.actions[0].reason,/Unresolved channel dependency/);
});
test('current everyone Administrator blocks channel mutations even when privileged restoration was approved',()=>{
  const saved=fixture(),current=currentEmpty();current.roles[0].permissions=String(P.Administrator);
  let plan=buildRestorePlan(saved,current,{allowPrivileged:true},now);
  assert.ok(plan.actions.filter(item=>item.objectType==='channel').every(item=>item.status==='blocked'));
  assert.match(action(plan,categoryId).reason,/@everyone Administrator/);
  assert.equal(action(plan,roleId).status,'planned');
  const changed=fixture();changed.roles[0].permissions=String(P.Administrator);changed.channels[1].name='changed';
  plan=buildRestorePlan(saved,changed,{mode:'rollback',ids:[channelId],allowPrivileged:true},now);
  assert.equal(action(plan,channelId).status,'blocked');assert.match(action(plan,channelId).reason,/@everyone Administrator/);
  changed.roles[0].permissions=String(P.MentionEveryone);
  plan=buildRestorePlan(saved,changed,{mode:'rollback',ids:[channelId]},now);
  assert.equal(action(plan,channelId).status,'planned');
});

test('member-specific overwrites require explicit approval and personal denies cannot disappear silently',()=>{
  const saved=fixture();saved.channels[1].permissionOverwrites.push({id:memberId,type:1,allow:'0',deny:String(P.ViewChannel)});
  let plan=buildRestorePlan(saved,currentEmpty(),{},now);
  assert.equal(action(plan,channelId).status,'blocked');assert.match(action(plan,channelId).reason,/Member-specific/);
  plan=buildRestorePlan(saved,currentEmpty(),{allowMemberOverwrites:true},now);
  assert.equal(action(plan,channelId).status,'planned');
  const current=clone(saved),withoutPersonal=fixture();
  plan=buildRestorePlan(withoutPersonal,current,{mode:'rollback',ids:[channelId]},now);
  assert.equal(action(plan,channelId).status,'blocked');assert.match(action(plan,channelId).reason,/Member-specific/);
});

test('risky channel allows and dangerous-deny removal require privileged approval',()=>{
  const saved=fixture(),current=clone(saved);
  saved.channels[1].permissionOverwrites[1].allow=String(P.ViewChannel|P.ManageChannels);
  let plan=buildRestorePlan(saved,current,{mode:'rollback',ids:[channelId]},now);
  assert.equal(action(plan,channelId).status,'blocked');assert.equal(action(plan,channelId).dangerous,true);
  plan=buildRestorePlan(saved,current,{mode:'rollback',ids:[channelId],allowPrivileged:true},now);
  assert.equal(action(plan,channelId).status,'planned');
  const original=fixture();current.channels[1].permissionOverwrites[1].deny=String(P.ManageRoles);
  plan=buildRestorePlan(original,current,{mode:'rollback',ids:[channelId]},now);
  assert.equal(action(plan,channelId).status,'blocked');
  original.channels[1].permissionOverwrites=original.channels[1].permissionOverwrites.slice(0,1);
  plan=buildRestorePlan(original,current,{mode:'rollback',ids:[channelId]},now);
  assert.equal(action(plan,channelId).status,'blocked');
});

test('guild rollback requires explicit selection and safety downgrades require their own approval',()=>{
  const saved=fixture(),current=clone(saved);saved.guild.verificationLevel=1;current.guild.verificationLevel=4;
  let plan=buildRestorePlan(saved,current,{mode:'rollback',scope:'settings',ids:[guildId]},now);
  assert.equal(plan.actions.length,1);assert.equal(plan.actions[0].status,'blocked');assert.match(plan.actions[0].reason,/safety settings/);
  plan=buildRestorePlan(saved,current,{mode:'rollback',scope:'settings',ids:[guildId],allowSecurityDowngrade:true},now);
  assert.equal(plan.actions[0].status,'planned');
  assert.equal(plan.actions[0].after.systemChannelFlags,'0');
  plan=buildRestorePlan(saved,current,{scope:'settings'},now);
  assert.equal(plan.actions[0].status,'skipped');
});

test('guild channel references are explicit dependencies and changed channel types are blocked',()=>{
  const saved=fixture();saved.guild.systemChannelId=channelId;
  let plan=buildRestorePlan(saved,currentEmpty(),{mode:'rollback',scope:'settings',ids:[guildId]},now);
  assert.equal(plan.actions[0].status,'blocked');assert.deepEqual(plan.actions[0].deps,[{kind:'channel',oldId:channelId}]);
  const current=fixture();current.channels[1].type=2;
  plan=buildRestorePlan(fixture(),current,{mode:'rollback',ids:[channelId]},now);
  assert.equal(action(plan,channelId).status,'blocked');assert.match(action(plan,channelId).reason,/channel type changed/);
});

test('canonical fingerprints exclude volatile positions and forum tag IDs but preserve access fields',()=>{
  const one={...fixture().roles[1],position:1},two={...one,position:99};
  assert.equal(fingerprint(roleState(one)),fingerprint(roleState(two)));
  const text=fixture().channels[1],moved={...text,position:40};
  assert.equal(fingerprint(channelState(text)),fingerprint(channelState(moved)));
  const forum={...text,type:15,availableTags:[{id:managedId,name:'Help',moderated:true,emojiName:'✅'}],
    defaultReactionEmoji:{emojiName:'✅'},defaultForumLayout:1};
  const replacement={...forum,availableTags:[{...forum.availableTags[0],id:extraRoleId}]};
  assert.equal(fingerprint(channelState(forum)),fingerprint(channelState(replacement)));
  replacement.availableTags[0].moderated=false;
  assert.notEqual(fingerprint(channelState(forum)),fingerprint(channelState(replacement)));
  assert.equal(Object.hasOwn(channelState({...text,type:2}),'topic'),false);
  assert.equal(Object.hasOwn(channelState(text),'bitrate'),false);
  assert.equal(guildState({name:'x',systemChannelFlags:4}).systemChannelFlags,'4');
});

test('forum plans preserve configuration and report tag-ID and post-reconstruction limits',()=>{
  const saved=fixture();Object.assign(saved.channels[1],{type:15,availableTags:[{id:managedId,name:'Help',emojiName:'✅'}],
    defaultReactionEmoji:{emojiName:'✅'},defaultThreadRateLimitPerUser:15});
  const plan=buildRestorePlan(saved,currentEmpty(),{},now),forum=action(plan,channelId);
  assert.equal(forum.status,'planned');assert.equal(forum.after.availableTags[0].id,undefined);
  assert.equal(forum.after.defaultReactionEmoji.emojiName,'✅');assert.equal(forum.after.defaultThreadRateLimitPerUser,15);
  assert.ok(plan.unsupported.some(value=>value.includes('Forum/media tags')));
});

test('planning rejects foreign, malformed, duplicate or unresolved snapshot metadata and invalid clocks',()=>{
  const saved=fixture();
  const foreign=fixture();foreign.guildId=memberId;foreign.roles[0].id=memberId;foreign.channels[1].permissionOverwrites[0].id=memberId;
  assert.throws(()=>buildRestorePlan(saved,foreign,{},now),/different server/);
  for(const mutate of [
    value=>value.roles.push(clone(value.roles[1])),
    value=>value.channels.push(clone(value.channels[0])),
    value=>value.channels[1].parentId=memberId,
    value=>value.channels[1].permissionOverwrites[1].id=memberId,
  ]) {const bad=fixture();mutate(bad);assert.throws(()=>buildRestorePlan(bad,fixture(),{},now),/Invalid/);}
  for(const clock of [NaN,-1,1.5,Number.MAX_SAFE_INTEGER]) assert.throws(()=>buildRestorePlan(saved,fixture(),{},clock),/planning time/);
});

test('plan generation does not mutate inputs and only random action IDs differ across replay',()=>{
  const saved=fixture(),current=currentEmpty(),before=JSON.stringify({saved,current});
  const one=buildRestorePlan(saved,current,{},now),two=buildRestorePlan(saved,current,{},now);
  assert.equal(JSON.stringify({saved,current}),before);
  const withoutIds=plan=>({...plan,actions:plan.actions.map(({id,...action})=>action)});
  assert.deepEqual(withoutIds(one),withoutIds(two));
  assert.notEqual(one.actions[0].id,two.actions[0].id);
});
