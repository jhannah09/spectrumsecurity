import test from 'node:test';
import assert from 'node:assert/strict';
import {AuditLogEvent,PermissionFlagsBits as P} from 'discord.js';
import {isExpectedRecoveryAudit} from '../src/recovery/corroborate.js';
import {normalizeAuditEntry} from '../src/discord/defense-adapter.js';
import {sealRecovery} from '../src/recovery/crypto.js';

const guildId='123456789012345678',botId='223456789012345678',roleId='323456789012345678';
const channelId='423456789012345678',newRoleId='523456789012345678',otherId='623456789012345678';
const planId='11111111-1111-4111-8111-111111111111',actionId='22222222-2222-4222-8222-222222222222';
const roleCreateId='33333333-3333-4333-8333-333333333333',now=1_800_000_000_000;
const keyring={activeKeyId:'v1',keys:new Map([['v1',Buffer.alloc(32,17)]])};
const clone=value=>structuredClone(value);
function normalized(entry,gateId=roleId) {
  return normalizeAuditEntry(entry,{id:guildId,roles:{cache:new Map()}},botId,now,{unverifiedRoleId:gateId});
}
function roleFixture() {
  const before={name:'Before',color:0,hoist:false,mentionable:false,permissions:'0'};
  const after={...before,name:'Restored',permissions:String(P.Administrator)};
  const action={id:actionId,kind:'role_update',oldId:roleId,objectType:'role',status:'planned',before,after};
  const record={id:planId,guildId,status:'running',
    plan:{version:1,guildId,options:{allowPrivileged:true,allowMemberOverwrites:false},actions:[action],
      mappings:[{kind:'role',oldId:roleId,newId:roleId,status:'existing'}]},
    actions:[{id:actionId,kind:'role_update',oldId:roleId,targetId:roleId,status:'running',updatedAt:now}],
    mappings:[{kind:'role',oldId:roleId,newId:roleId,status:'existing'}]};
  const entry={id:'923456789012345678',executorId:botId,targetId:roleId,createdTimestamp:now,
    action:AuditLogEvent.RoleUpdate,reason:`Spectrum Security recovery ${planId} ${actionId}`,
    changes:[{key:'permissions',old:'0',new:String(P.Administrator)},{key:'name',old:'Before',new:'Restored'}]};
  const calls=[];
  const services={getRestorePlan:async(db,guild,id,keys)=>{
    calls.push({db,guild,id,keys});assert.equal(guild,guildId);assert.equal(id,planId);assert.equal(keys,keyring);return record;
  }};
  return {entry,event:normalized(entry),record,action,calls,services};
}

test('own role updates need exact approved permission and scalar changes plus recent running/applied state',async()=>{
  const f=roleFixture();assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),true);
  assert.equal(f.calls.length,1);f.record.actions[0].status='applied';f.record.status='completed';
  assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),true);
});

test('a forged reason, nonself event, wrong IDs or mismatched raw provenance never suppresses detection',async()=>{
  for(const mutate of [
    f=>{f.entry.reason='Spectrum Security recovery forged';},
    f=>{f.event.details.selfExecutor=false;},
    f=>{f.entry.executorId=otherId;},
    f=>{f.entry.targetId=otherId;},
    f=>{f.event.id='audit:another-entry';},
    f=>{f.event.occurredAt++;},
    f=>{f.entry.createdTimestamp=NaN;},
    f=>{f.event.details.auditAction=AuditLogEvent.RoleCreate;},
    f=>{f.entry.action=AuditLogEvent.RoleCreate;},
  ]) {
    const f=roleFixture();mutate(f);
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),false);
    assert.equal(f.calls.length,0);
  }
  const f=roleFixture();assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},null,f.services),false);
});

test('only one matching authenticated action description and active journal can corroborate a reason',async()=>{
  for(const mutate of [
    f=>{f.record.id=actionId;},
    f=>{f.record.guildId=otherId;},
    f=>{f.record.plan.guildId=otherId;},
    f=>{f.record.status='draft';},
    f=>{f.record.status='cancelled';},
    f=>{f.record.actions[0].status='planned';},
    f=>{f.record.actions[0].status='review';},
    f=>{f.record.actions[0].targetId=otherId;},
    f=>{f.record.actions[0].kind='channel_update';},
    f=>{f.record.actions[0].oldId=otherId;},
    f=>{f.action.status='blocked';},
    f=>{f.record.plan.actions=[];},
    f=>{f.record.actions.push(clone(f.record.actions[0]));},
  ]) {
    const f=roleFixture();mutate(f);
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),false);
  }
});

test('timestamp proof accepts the exact thirty-second boundary and rejects stale or malformed updates',async()=>{
  for(const difference of [-30_000,30_000]) {
    const f=roleFixture();f.record.actions[0].updatedAt=now+difference;
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),true);
  }
  for(const value of [now-30_001,now+30_001,undefined,NaN,String(now)]) {
    const f=roleFixture();f.record.actions[0].updatedAt=value;
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),false);
  }
});

test('missing permission proof, different new bits, unknown fields and duplicate changes are not exempt',async()=>{
  for(const mutate of [
    f=>{delete f.entry.changes[0].old;},
    f=>{delete f.entry.changes[0].new;},
    f=>{f.entry.changes[0].new=String(P.ManageRoles);},
    f=>{f.entry.changes[0].old=null;},
    f=>{f.entry.changes[0].new=(1n<<130n).toString();},
    f=>{f.entry.changes[1].new='Different';},
    f=>{f.entry.changes.push({key:'icon_hash',old:null,new:'unplanned'});},
    f=>{f.entry.changes.push(clone(f.entry.changes[0]));},
    f=>{f.record.plan.options.allowPrivileged=false;},
    f=>{f.action.before=null;},
  ]) {
    const f=roleFixture();mutate(f);
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),false);
  }
});

function overwriteFixture(mode='create') {
  const f=roleFixture();
  f.action.kind='channel_update';f.action.oldId=channelId;f.action.objectType='channel';
  const base={type:0,name:'general',parentId:null,permissionOverwrites:[{id:guildId,type:0,allow:'0',deny:String(P.ViewChannel)}]};
  f.action.before=clone(base);f.action.after=clone(base);
  f.record.actions[0].kind='channel_update';f.record.actions[0].oldId=channelId;f.record.actions[0].targetId=channelId;
  f.record.plan.mappings=[{kind:'role',oldId:guildId,newId:guildId,status:'existing'},
    {kind:'role',oldId:roleId,newId:null,status:'unresolved'}];
  f.record.mappings=[{kind:'role',oldId:guildId,newId:guildId,status:'existing'},
    {kind:'role',oldId:roleId,newId:newRoleId,status:'created'}];
  f.record.plan.actions.push({id:roleCreateId,kind:'role_create',oldId:roleId,status:'planned',after:{permissions:'0'}});
  f.record.actions.push({id:roleCreateId,kind:'role_create',oldId:roleId,targetId:newRoleId,status:'applied',updatedAt:now-1000});
  f.entry.targetId=channelId;f.entry.extra={id:newRoleId,type:0};
  if(mode==='create') {
    f.action.after.permissionOverwrites.push({id:roleId,type:0,allow:String(P.ManageChannels),deny:'0'});
    f.entry.action=AuditLogEvent.ChannelOverwriteCreate;
    f.entry.changes=[{key:'allow',new:String(P.ManageChannels)},{key:'id',new:newRoleId},{key:'type',new:0}];
  } else {
    f.record.plan.mappings[1]={kind:'role',oldId:roleId,newId:roleId,status:'existing'};
    f.record.mappings[1]={kind:'role',oldId:roleId,newId:roleId,status:'existing'};
    f.entry.extra.id=roleId;f.record.plan.options.allowPrivileged=false;
    f.action.before.permissionOverwrites.push({id:roleId,type:0,allow:'0',deny:String(P.ViewChannel)});
    if(mode==='update') {
      f.action.after.permissionOverwrites.push({id:roleId,type:0,allow:'0',deny:'0'});
      f.entry.action=AuditLogEvent.ChannelOverwriteUpdate;
      f.entry.changes=[{key:'deny',old:String(P.ViewChannel),new:'0'}];
    } else {
      f.entry.action=AuditLogEvent.ChannelOverwriteDelete;
      f.entry.changes=[{key:'deny',old:String(P.ViewChannel)},{key:'id',old:roleId},{key:'type',old:0}];
    }
  }
  f.event=normalized(f.entry,roleId);
  return f;
}

test('overwrite creation binds the remapped role to its confirmed created action and exact bit change',async()=>{
  const f=overwriteFixture();
  assert.equal(f.event.kind,'permission_overwrite');
  assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),true);
  for(const mutate of [
    value=>{value.record.mappings[1].newId=otherId;},
    value=>{value.record.actions[1].targetId=otherId;},
    value=>{value.record.actions[1].status='running';},
    value=>{value.record.plan.actions[1].status='blocked';},
    value=>{value.entry.extra.id=otherId;},
    value=>{value.entry.extra.type=1;},
    value=>{value.entry.changes[0].new=String(P.ManageRoles);},
    value=>{value.record.plan.options.allowPrivileged=false;},
  ]) {
    const failed=overwriteFixture();mutate(failed);
    assert.equal(await isExpectedRecoveryAudit(failed.event,failed.entry,{},keyring,failed.services),false);
  }
});

test('gate deny removal and deletion require actual old/new proof rather than the reason alone',async()=>{
  for(const mode of ['update','delete']) {
    const f=overwriteFixture(mode);
    assert.equal(f.event.kind,'gate_overwrite_removed');
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),true);
    f.entry.changes=[];
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),false);
  }
});

test('partial permission diffs, missing changed fields and unrelated overwrite changes are never exempt',async()=>{
  for(const mutate of [
    f=>{delete f.entry.changes[0].old;},
    f=>{delete f.entry.changes[0].new;},
    f=>{f.entry.changes[0].old='0';},
    f=>{f.entry.changes.push({key:'name',old:'before',new:'after'});},
    f=>{f.entry.changes.push(clone(f.entry.changes[0]));},
    f=>{f.entry.changes=[{key:'allow',old:'0',new:'0'}];},
    f=>{f.action.after.permissionOverwrites[1].allow=String(P.ManageChannels);f.record.plan.options.allowPrivileged=true;},
    f=>{f.record.mappings[1].newId=newRoleId;},
    f=>{f.action.before.permissionOverwrites.push({id:roleId,type:1,allow:'0',deny:'0'});},
  ]) {
    const f=overwriteFixture('update');mutate(f);
    assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),false);
  }
});

test('member overwrite edits need separate member-specific approval',async()=>{
  const f=overwriteFixture('update');f.action.before.permissionOverwrites[1].type=1;f.action.after.permissionOverwrites[1].type=1;f.entry.extra.type=1;
  assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),false);
  f.record.plan.options.allowMemberOverwrites=true;
  assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,f.services),true);
});

test('missing plans are ordinary uncorroborated evidence while database and crypto errors are surfaced',async()=>{
  const f=roleFixture();
  assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,{},keyring,{getRestorePlan:async()=>{throw new Error('Restore plan not found in this server');}}),false);
  await assert.rejects(isExpectedRecoveryAudit(f.event,f.entry,{},keyring,{getRestorePlan:async()=>{throw new Error('Database unavailable');}}),/Database unavailable/);
});

test('default lookup authenticates the encrypted plan and rejects changed ciphertext',async()=>{
  const f=roleFixture(),snapshotId='44444444-4444-4444-8444-444444444444';
  Object.assign(f.record.plan,{authVersion:1,snapshotId,safetySnapshotId:snapshotId,actorId:botId,createdAt:now-1000,expiresAt:now+30000});
  const envelope=sealRecovery(f.record.plan,{purpose:'plan',guildId,id:planId},keyring);
  const db={execute:async(sql,args)=>{
    assert.equal(args[0],guildId);assert.equal(args[1],planId);
    if(sql.startsWith('SELECT * FROM recovery_restore_plans')) return [[{
      id:planId,guild_id:guildId,snapshot_id:snapshotId,safety_snapshot_id:snapshotId,status:'running',actor_id:botId,created_ms:now-1000,expires_ms:now+30000,
      payload:Buffer.from(JSON.stringify(envelope))}]];
    if(sql.startsWith('SELECT * FROM recovery_restore_actions')) return [[{
      id:actionId,guild_id:guildId,plan_id:planId,ordinal:0,kind:'role_update',old_id:roleId,target_id:roleId,status:'running',updated_ms:String(now),details:'{}'}]];
    if(sql.startsWith('SELECT * FROM recovery_restore_mappings')) return [[{
      guild_id:guildId,plan_id:planId,object_kind:'role',old_id:roleId,new_id:roleId,status:'existing',updated_ms:now-1000}]];
    throw new Error('Unexpected query');
  }};
  assert.equal(await isExpectedRecoveryAudit(f.event,f.entry,db,keyring),true);
  envelope.ciphertext=(envelope.ciphertext[0]==='A'?'B':'A')+envelope.ciphertext.slice(1);
  await assert.rejects(isExpectedRecoveryAudit(f.event,f.entry,db,keyring),/Invalid|authentication|decrypt|Recovery/i);
});
