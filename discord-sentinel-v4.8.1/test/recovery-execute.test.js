import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {AuditLogEvent,Guild,PermissionFlagsBits as P} from 'discord.js';
import {executeRestorePlan,reconcileRestoreAction,resolveRestoreAction,restorePayload} from '../src/recovery/execute.js';
import {channelState,guildState,roleState} from '../src/recovery/plan.js';

const guildId='123456789012345678',ownerId='223456789012345678',botId='323456789012345678';
const oldRole='423456789012345678',newRole='523456789012345678';
const oldChannel='623456789012345678',newChannel='723456789012345678';
const categoryId='823456789012345678',newCategory='923456789012345678';
const now=1_800_000_000_000;
const role=(id,name='Member',permissions='0')=>({id,name,permissions,color:0,hoist:false,mentionable:false,position:5,managed:false,everyone:id===guildId});
const channel=(id,parentId=null,type=0)=>({id,type,name:'private',parentId,position:0,topic:null,nsfw:false,rateLimitPerUser:0,
  defaultAutoArchiveDuration:null,permissionOverwrites:[{id:guildId,type:0,allow:'0',deny:String(P.ViewChannel)}]});
const settings=()=>({name:'Safe guild',description:null,verificationLevel:2,explicitContentFilter:2,defaultMessageNotifications:1,
  afkTimeout:300,afkChannelId:null,systemChannelId:null,systemChannelFlags:'0',preferredLocale:'en-US'});
const descriptor=(kind,objectType,oldId,before,after,deps=[])=>({id:randomUUID(),kind,objectType,oldId,before,after,deps,status:'planned',dangerous:false,reason:null});

function fixture(descriptors=null,{presentRole=false,presentChannel=false}={}) {
  const actions=descriptors || [descriptor('role_create','role',oldRole,null,roleState(role(oldRole)))];
  const calls=[];
  const current={version:1,guildId,capturedBy:ownerId,createdAt:now,guild:settings(),
    roles:[role(guildId,'@everyone'),...(presentRole?[role(oldRole)]:[])],channels:presentChannel?[channel(oldChannel)]:[],warnings:[],excluded:[]};
  const record={id:randomUUID(),guildId,snapshotId:randomUUID(),actorId:ownerId,status:'draft',createdAt:now,expiresAt:now+3_600_000,
    plan:{version:1,guildId,createdAt:now,expiresAt:now+3_600_000,options:{allowPrivileged:false,allowMemberOverwrites:false,allowSecurityDowngrade:false},actions},
    actions:actions.map((action,ordinal)=>({id:action.id,ordinal,status:action.status,targetId:action.before?action.oldId:null,error:null,details:{}})),
    mappings:[{kind:'role',oldId:guildId,newId:guildId,status:'existing'},
      ...actions.filter(action=>action.objectType!=='guild').map(action=>({kind:action.objectType,oldId:action.oldId,
        newId:action.before?action.oldId:null,status:action.before?'existing':'unresolved'}))]};
  const sdkRoles=new Map();
  const sdkRole=value=>({...value,guild:{id:guildId},permissions:{bitfield:BigInt(value.permissions)},editable:true,
    comparePositionTo:()=>-1});
  for(const value of current.roles) sdkRoles.set(value.id,sdkRole(value));
  const me={id:botId,permissions:{has:()=>true},roles:{highest:{position:100}}};
  const guild={id:guildId,ownerId,client:{user:{id:botId}},
    fetch:async()=>{calls.push('owner:fetch');return guild;},
    members:{fetchMe:async options=>{assert.equal(options.force,true);calls.push('me:fetch');return me;}},
    roles:{cache:sdkRoles,fetch:async id=>sdkRoles.get(id),
      create:async options=>{
        calls.push('role:create');assert.equal(typeof options.permissions,'bigint');
        const value={...role(newRole),...options,permissions:String(options.permissions)};delete value.reason;
        current.roles.push(value);sdkRoles.set(value.id,sdkRole(value));return sdkRoles.get(value.id);
      },
      edit:async(id,options)=>{
        calls.push('role:edit');const index=current.roles.findIndex(value=>value.id===id);
        current.roles[index]={...current.roles[index],...options,permissions:String(options.permissions)};
        sdkRoles.set(id,sdkRole(current.roles[index]));return sdkRoles.get(id);
      }},
    channels:{
      create:async options=>{
        calls.push('channel:create');const id=options.type===4?newCategory:newChannel;
        const value={...channel(id,options.parent,options.type),...options,parentId:options.parent,
          permissionOverwrites:options.permissionOverwrites.map(overwrite=>({...overwrite,allow:String(overwrite.allow),deny:String(overwrite.deny)}))};
        delete value.reason;delete value.parent;current.channels.push(value);return {...value,guildId};
      },
      edit:async(id,options)=>{
        calls.push('channel:edit');const index=current.channels.findIndex(value=>value.id===id);
        current.channels[index]={...current.channels[index],...options,parentId:options.parent,
          permissionOverwrites:options.permissionOverwrites.map(overwrite=>({...overwrite,allow:String(overwrite.allow),deny:String(overwrite.deny)}))};
        return {...current.channels[index],guildId};
      }},
    edit:async options=>{calls.push('guild:edit');current.guild={...options,afkChannelId:options.afkChannel,systemChannelId:options.systemChannel,
      systemChannelFlags:String(options.systemChannelFlags)};delete current.guild.reason;delete current.guild.afkChannel;delete current.guild.systemChannel;return guild;},
    fetchAuditLogs:async()=>({entries:new Map()})};
  const db={};
  const services={now:()=>now,
    readMembershipSettings:async()=>null,
    withGuildLock:async(id,callback,options)=>{assert.equal(id,guildId);assert.equal(options.priority,20);calls.push('lock');return callback(db);},
    getRestorePlan:async()=>structuredClone(record),
    startPlan:async()=>{calls.push('plan:running-and-hold');record.status='running';},
    setPlanStatus:async(db,gid,pid,status)=>{calls.push(`plan:${status}`);record.status=status;},
    setActionStatus:async(db,gid,pid,id,status,details={})=>{
      calls.push(`action:${status}`);Object.assign(record.actions.find(action=>action.id===id),{status,...details});
    },
    commitApplied:async(db,gid,pid,id,details)=>{
      calls.push('action:applied');Object.assign(record.actions.find(action=>action.id===id),{status:'applied',targetId:details.targetId,details:details.details});
      if(details.mapping) Object.assign(record.mappings.find(mapping=>mapping.kind===details.mapping.kind&&mapping.oldId===details.mapping.oldId),
        {newId:details.mapping.newId,status:'created'});
    },
    captureGuildSnapshot:async()=>{calls.push('capture');return structuredClone(current);}
  };
  return {calls,current,record,guild,me,sdkRoles,services,actions};
}

test('recovery commits its hold and running action before a role mutation and persists the new ID',async()=>{
  const f=fixture();
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.status,'completed');assert.equal(result.counts.applied,1);
  assert.ok(f.calls.indexOf('plan:running-and-hold')<f.calls.indexOf('role:create'));
  assert.ok(f.calls.indexOf('action:running')<f.calls.indexOf('role:create'));
  assert.ok(f.calls.indexOf('role:create')<f.calls.indexOf('action:applied'));
  assert.equal(f.record.mappings.find(mapping=>mapping.oldId===oldRole).newId,newRole);
});

test('failed durable running transition prevents any Discord write',async()=>{
  const f=fixture();f.services.setActionStatus=async(db,gid,pid,id,status)=>{if(status==='running') throw new Error('DB offline');};
  await assert.rejects(executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services}),/DB offline/);
  assert.ok(!f.calls.includes('role:create'));
});

test('expired plans, a different owner and cross-guild records cannot mutate Discord',async()=>{
  for(const change of [
    f=>{f.record.expiresAt=now-1;},f=>{f.guild.ownerId='different-owner';},f=>{f.record.guildId='different-guild';}
  ]) {
    const f=fixture();change(f);
    try {await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});} catch(error) {
      assert.match(error.message,/owner|server/);
    }
    assert.ok(!f.calls.includes('role:create'));
  }
});

test('live managed, hierarchy and default-role protections are rechecked',async()=>{
  for(const change of [
    f=>{f.sdkRoles.get(oldRole).managed=true;},
    f=>{f.sdkRoles.get(oldRole).editable=false;},
    f=>{f.sdkRoles.get(oldRole).comparePositionTo=()=>0;},
    f=>{f.me.permissions.has=()=>false;},
    f=>{f.record.plan.actions[0].oldId=guildId;f.record.mappings=f.record.mappings.filter(mapping=>mapping.oldId!==oldRole);}
  ]) {
    const before=roleState(role(oldRole)),after={...before,name:'Updated'};
    const f=fixture([descriptor('role_update','role',oldRole,before,after)],{presentRole:true});change(f);
    const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
    assert.ok(result.counts.blocked||result.counts.conflict);assert.ok(!f.calls.includes('role:edit'));
  }
});

test('external configuration drift is a conflict, not a silent overwrite',async()=>{
  const before=roleState(role(oldRole)),after={...before,name:'Restored'};
  const f=fixture([descriptor('role_update','role',oldRole,before,after)],{presentRole:true});
  f.current.roles.find(value=>value.id===oldRole).name='Admin changed this';
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.conflict,1);assert.ok(!f.calls.includes('role:edit'));
});

test('current membership policy blocks a privileged Verified restore even with risk approval',async()=>{
  const before=roleState(role(oldRole)),after={...before,permissions:String(P.ManageMessages)};
  const f=fixture([descriptor('role_update','role',oldRole,before,after)],{presentRole:true});
  f.record.plan.options.allowPrivileged=true;
  f.services.readMembershipSettings=async()=>({verified_role_id:oldRole});
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.blocked,1);assert.ok(!f.calls.includes('role:edit'));
  assert.match(f.record.actions[0].error,/verification reward role/);
});

test('new quarantine restrictions after planning prevent a channel write',async()=>{
  const f=fixture([descriptor('channel_create','channel',oldChannel,null,channelState(channel(oldChannel)),[{kind:'role',oldId:guildId}])],{presentRole:true});
  f.services.readMembershipSettings=async()=>({quarantine_enabled:1,quarantine_role_id:oldRole});
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.blocked,1);assert.ok(!f.calls.includes('channel:create'));
  assert.match(f.record.actions[0].error,/restrictions changed/);
});

test('live quarantine role escalation blocks channel restoration before any write',async()=>{
  const f=fixture([descriptor('channel_create','channel',oldChannel,null,channelState(channel(oldChannel)),[{kind:'role',oldId:guildId}])],{presentRole:true});
  f.current.roles.find(value=>value.id===oldRole).permissions=String(P.Administrator);
  f.services.readMembershipSettings=async()=>({quarantine_enabled:1,quarantine_role_id:oldRole});
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.blocked,1);assert.ok(!f.calls.includes('channel:create'));
  assert.match(f.record.actions[0].error,/unsafe guild permissions/);
});

test('dangerous grants and removal of personal denies need their explicit reviewed flags',async()=>{
  const dangerous=fixture([descriptor('role_create','role',oldRole,null,roleState(role(oldRole,'Privileged',String(P.Administrator))))]);
  assert.equal((await executeRestorePlan(dangerous.guild,dangerous.record.id,ownerId,{}, {services:dangerous.services})).counts.blocked,1);
  const before=channel(oldChannel);before.permissionOverwrites.push({id:ownerId,type:1,allow:'0',deny:String(P.ViewChannel)});
  const after=channelState(channel(oldChannel));
  const f=fixture([descriptor('channel_update','channel',oldChannel,channelState(before),after)],{presentChannel:true});
  f.current.channels[0]=before;
  assert.equal((await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services})).counts.blocked,1);
  assert.ok(!f.calls.includes('channel:edit'));
});

test('recreated role/category mappings resolve parents and every privacy overwrite',async()=>{
  const desired=channel(oldChannel,categoryId);desired.permissionOverwrites.push({id:oldRole,type:0,allow:String(P.ViewChannel),deny:'0'});
  const roleAction=descriptor('role_create','role',oldRole,null,roleState(role(oldRole)));
  const parentAction=descriptor('channel_create','channel',categoryId,null,channelState(channel(categoryId,null,4)),[{kind:'role',oldId:guildId}]);
  const childAction=descriptor('channel_create','channel',oldChannel,null,channelState(desired),
    [{kind:'role',oldId:guildId},{kind:'role',oldId:oldRole},{kind:'channel',oldId:categoryId}]);
  const f=fixture([roleAction,parentAction,childAction]);
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.applied,3);
  const created=f.current.channels.find(value=>value.id===newChannel);
  assert.equal(created.parentId,newCategory);
  assert.deepEqual(created.permissionOverwrites,[{id:guildId,type:0,allow:'0',deny:String(P.ViewChannel)},
    {id:newRole,type:0,allow:String(P.ViewChannel),deny:'0'}]);
});

test('unresolved or removed dependencies block channel creation',async()=>{
  const desired=channel(oldChannel,categoryId);
  const f=fixture([descriptor('channel_create','channel',oldChannel,null,channelState(desired),[{kind:'channel',oldId:categoryId}])]);
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.blocked,1);assert.ok(!f.calls.includes('channel:create'));
});

test('mapped overwrite identities are resorted before comparing Discord results',()=>{
  const f=fixture(),existingRole='503456789012345678';
  f.current.roles.push(role(existingRole),role(newRole));
  f.record.mappings.push({kind:'role',oldId:existingRole,newId:existingRole,status:'existing'});
  Object.assign(f.record.mappings.find(mapping=>mapping.oldId===oldRole),{newId:newRole,status:'created'});
  const desired=channel(oldChannel);desired.permissionOverwrites.push(
    {id:oldRole,type:0,allow:String(P.ViewChannel),deny:'0'},
    {id:existingRole,type:0,allow:'0',deny:String(P.SendMessages)});
  const action=descriptor('channel_create','channel',oldChannel,null,channelState(desired));
  const resolved=resolveRestoreAction(action,f.record,f.current);
  assert.deepEqual(resolved.after.permissionOverwrites.map(overwrite=>overwrite.id),[guildId,existingRole,newRole]);
});

test('fresh @everyone Administrator blocks channel recovery even if its plan was safe',async()=>{
  const f=fixture([descriptor('channel_create','channel',oldChannel,null,channelState(channel(oldChannel)))]);
  f.current.roles[0].permissions=String(P.Administrator);
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.blocked,1);assert.ok(!f.calls.includes('channel:create'));
});

test('ambiguous Discord or completion failures become review and are never blindly repeated',async()=>{
  for(const failure of ['api','completion']) {
    const f=fixture();
    if(failure==='api') f.guild.roles.create=async()=>{f.calls.push('role:create');throw new Error('Connection lost after request');};
    else f.services.commitApplied=async()=>{throw new Error('DB commit failed');};
    const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
    assert.equal(result.status,'review');assert.equal(result.counts.review,1);
    await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
    assert.equal(f.calls.filter(call=>call==='role:create').length,1);
  }
});

test('calls left running after restart are marked review without repeating an API write',async()=>{
  const f=fixture();f.record.status='running';f.record.actions[0].status='running';
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.status,'review');assert.equal(result.counts.review,1);assert.ok(!f.calls.includes('role:create'));
});

test('small batches allow urgent work between actions and preserve skipped/blocked outcomes',async()=>{
  const actions=[descriptor('role_create','role',oldRole,null,roleState(role(oldRole))),
    descriptor('channel_create','channel',oldChannel,null,channelState(channel(oldChannel)))];
  const f=fixture(actions);
  let result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {limit:1,services:f.services});
  assert.equal(result.processed,1);assert.equal(result.status,'running');assert.ok(!f.calls.includes('channel:create'));
  result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {limit:1,services:f.services});
  assert.equal(result.status,'completed');assert.equal(result.counts.applied,2);
  await assert.rejects(executeRestorePlan(f.guild,f.record.id,ownerId,{}, {limit:11,services:f.services}),/1–10/);
});

test('guild safety downgrade and channel reference mapping are enforced again at execution',async()=>{
  const before=guildState(settings()),after={...before,verificationLevel:0};
  const f=fixture([descriptor('guild_update','guild',guildId,before,after)]);
  const result=await executeRestorePlan(f.guild,f.record.id,ownerId,{}, {services:f.services});
  assert.equal(result.counts.blocked,1);assert.ok(!f.calls.includes('guild:edit'));
});

test('SDK payloads preserve existing forum tag IDs and do not set hierarchy positions',()=>{
  const action={kind:'channel_update',objectType:'channel'};
  const after={...channelState(channel(oldChannel,null,15)),availableTags:[{name:'Help',moderated:false,emojiId:null,emojiName:'📌'}],
    defaultReactionEmoji:{emojiId:null,emojiName:'⭐'}};
  const payload=restorePayload(action,after,{availableTags:[{id:'tag-id',name:'Help',moderated:false,emojiId:null,emojiName:'📌'}]});
  assert.equal(payload.availableTags[0].id,'tag-id');assert.deepEqual(payload.availableTags[0].emoji,{name:'📌'});
  assert.deepEqual(payload.defaultReactionEmoji,{id:null,name:'⭐'});assert.ok(!Object.hasOwn(payload,'position'));
});

test('guild restore payload uses the installed SDK channel resolvers and numeric system flags',async()=>{
  const state={...guildState(settings()),afkChannelId:oldChannel,systemChannelId:newChannel,systemChannelFlags:'3'};
  const payload=restorePayload({objectType:'guild'},state);let body;
  const fake={id:guildId,client:{channels:{resolveId:id=>id},users:{resolveId:id=>id},
    rest:{patch:async(route,options)=>{body=options.body;return {}; }},actions:{GuildUpdate:{handle:()=>({updated:'result'})}}}};
  assert.equal(await Guild.prototype.edit.call(fake,payload),'result');
  assert.equal(body.afk_channel_id,oldChannel);assert.equal(body.system_channel_id,newChannel);assert.equal(body.system_channel_flags,3);
  assert.doesNotThrow(()=>JSON.stringify(body));
});

test('owner reconciliation needs exact target configuration plus matching bot audit evidence',async()=>{
  const f=fixture();f.record.status='review';f.record.actions[0].status='review';
  const target=role(newRole);f.current.roles.push(target);f.sdkRoles.set(newRole,{...target,editable:true,managed:false,comparePositionTo:()=>-1});
  let entries=[];
  f.guild.fetchAuditLogs=async options=>{assert.equal(options.type,AuditLogEvent.RoleCreate);return {entries:new Map(entries.map(entry=>[entry.id,entry]))};};
  await assert.rejects(reconcileRestoreAction(f.guild,f.record.id,f.actions[0].id,newRole,ownerId,{},f.services),/corroborates/);
  entries=[{id:'audit-id',executorId:botId,targetId:newRole,action:AuditLogEvent.RoleCreate,
    reason:`Spectrum Security recovery ${f.record.id} ${f.actions[0].id}`,createdTimestamp:now}];
  const result=await reconcileRestoreAction(f.guild,f.record.id,f.actions[0].id,newRole,ownerId,{},f.services);
  assert.equal(result.status,'applied');assert.equal(f.record.actions[0].status,'applied');
  assert.equal(f.record.mappings.find(mapping=>mapping.oldId===oldRole).newId,newRole);
  assert.ok(!f.calls.includes('role:create'));
});

test('copied recovery reasons from another executor or an old request never corroborate an action',async()=>{
  for(const mutate of [entry=>{entry.executorId=ownerId;},entry=>{entry.createdTimestamp=now-10000;},entry=>{entry.reason+=' forged';}]) {
    const f=fixture();f.record.status='review';f.record.actions[0].status='review';
    const target=role(newRole);f.current.roles.push(target);f.sdkRoles.set(newRole,{...target,editable:true,managed:false,comparePositionTo:()=>-1});
    const entry={id:'audit',executorId:botId,targetId:newRole,action:AuditLogEvent.RoleCreate,
      reason:`Spectrum Security recovery ${f.record.id} ${f.actions[0].id}`,createdTimestamp:now};mutate(entry);
    f.guild.fetchAuditLogs=async()=>({entries:new Map([['audit',entry]])});
    await assert.rejects(reconcileRestoreAction(f.guild,f.record.id,f.actions[0].id,newRole,ownerId,{},f.services),/corroborates/);
    assert.equal(f.record.actions[0].status,'review');
  }
});
