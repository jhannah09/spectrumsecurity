import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {PermissionFlagsBits as Permission} from 'discord.js';
import {validateSnapshot} from '../src/recovery/schema.js';
import {buildRestorePlan,fingerprint} from '../src/recovery/plan.js';
import {saveSnapshot,getSnapshot,createRestorePlan,getRestorePlan,setActionStatus,setPlanStatus,
  commitApplied,setReferenceReport} from '../src/recovery/store.js';

const guildId='123456789012345678',actorId='223456789012345678',roleId='323456789012345678';
const channelId='423456789012345678',newRoleId='523456789012345678',newChannelId='623456789012345678';
const keyring={activeKeyId:'test',keys:new Map([['test',Buffer.alloc(32,17)]])};
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;
function copy(value) {
  if(Buffer.isBuffer(value))return Buffer.from(value);
  if(Array.isArray(value))return value.map(copy);
  if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).map(([key,item])=>[key,copy(item)]));
  return value;
}
class MemoryDatabase {
  constructor() {this.snapshots=[];this.plans=[];this.actions=[];this.mappings=[];this.failMapping=false;}
  async beginTransaction() {this.backup=copy({snapshots:this.snapshots,plans:this.plans,actions:this.actions,mappings:this.mappings});}
  async commit() {this.backup=null;}
  async rollback() {Object.assign(this,this.backup);this.backup=null;}
  async execute(sql,params=[]) {
    const text=sql.replace(/\s+/g,' ').trim();
    if(text.startsWith('SELECT COUNT(*)')) {
      const table=text.includes('recovery_snapshots')?this.snapshots:this.plans;
      return [[{total:table.filter(row=>row.guild_id===params[0]).length}]];
    }
    if(text.startsWith('INSERT INTO recovery_snapshots')) {
      const [id,guild_id,actor_id,label,created_ms,key_id,payload,summary]=params;
      this.snapshots.push({id,guild_id,actor_id,label,created_ms,key_id,payload,summary});return [{affectedRows:1}];
    }
    if(text.startsWith('INSERT INTO recovery_restore_plans')) {
      const [id,guild_id,snapshot_id,safety_snapshot_id,actor_id,created_ms,expires_ms,updated_ms,payload]=params;
      this.plans.push({id,guild_id,snapshot_id,safety_snapshot_id,actor_id,created_ms,expires_ms,updated_ms,payload,status:'draft',reference_report:null});
      return [{affectedRows:1}];
    }
    if(text.startsWith('INSERT INTO recovery_restore_actions')) {
      const [id,guild_id,plan_id,ordinal,kind,old_id,target_id,status,last_error,updated_ms]=params;
      this.actions.push({id,guild_id,plan_id,ordinal,kind,old_id,target_id,status,last_error,updated_ms,details:'{}'});return [{affectedRows:1}];
    }
    if(text.startsWith('INSERT INTO recovery_restore_mappings')) {
      const [guild_id,plan_id,object_kind,old_id,new_id,status,updated_ms]=params;
      this.mappings.push({guild_id,plan_id,object_kind,old_id,new_id,status,updated_ms});return [{affectedRows:1}];
    }
    if(text.startsWith('INSERT INTO security_events'))return [{affectedRows:1}];
    if(text.startsWith('SELECT * FROM recovery_snapshots'))return [this.snapshots.filter(row=>row.guild_id===params[0]&&row.id===params[1])];
    if(text.startsWith('SELECT * FROM recovery_restore_plans'))return [this.plans.filter(row=>row.guild_id===params[0]&&row.id===params[1])];
    if(text.startsWith('SELECT * FROM recovery_restore_actions'))return [this.actions.filter(row=>row.guild_id===params[0]&&row.plan_id===params[1]).sort((a,b)=>a.ordinal-b.ordinal)];
    if(text.startsWith('SELECT * FROM recovery_restore_mappings'))return [this.mappings.filter(row=>row.guild_id===params[0]&&row.plan_id===params[1])
      .sort((a,b)=>a.object_kind.localeCompare(b.object_kind)||a.old_id.localeCompare(b.old_id))];
    if(text.startsWith('SELECT status FROM recovery_restore_actions'))return [this.actions.filter(row=>row.guild_id===params[0]&&row.plan_id===params[1]&&row.id===params[2])];
    if(text.startsWith("UPDATE recovery_restore_actions SET status='applied'")) {
      const [target_id,details,updated_ms,guild,plan,id]=params,row=this.actions.find(row=>row.guild_id===guild&&row.plan_id===plan&&row.id===id);
      if(!row)return [{affectedRows:0}];Object.assign(row,{status:'applied',target_id,details,updated_ms,last_error:null});return [{affectedRows:1}];
    }
    if(text.startsWith('UPDATE recovery_restore_actions SET status=?')) {
      const [status,target_id,last_error,details,updated_ms,guild,plan,id]=params,row=this.actions.find(row=>row.guild_id===guild&&row.plan_id===plan&&row.id===id);
      if(!row||row.status==='applied')return [{affectedRows:0}];Object.assign(row,{status,target_id:target_id??row.target_id,last_error,details,updated_ms});return [{affectedRows:1}];
    }
    if(text.startsWith('UPDATE recovery_restore_mappings')) {
      const [new_id,updated_ms,guild,plan,kind,old]=params,row=this.mappings.find(row=>row.guild_id===guild&&row.plan_id===plan&&row.object_kind===kind&&row.old_id===old);
      if(!row||this.failMapping)return [{affectedRows:0}];Object.assign(row,{new_id,updated_ms,status:'created'});return [{affectedRows:1}];
    }
    if(text.startsWith('UPDATE recovery_restore_plans SET status=?')) {
      const [status,updated_ms,guild,id]=params,row=this.plans.find(row=>row.guild_id===guild&&row.id===id);
      if(!row)return [{affectedRows:0}];Object.assign(row,{status,updated_ms});return [{affectedRows:1}];
    }
    if(text.startsWith('UPDATE recovery_restore_plans SET reference_report=?')) {
      const [reference_report,updated_ms,guild,id]=params,row=this.plans.find(row=>row.guild_id===guild&&row.id===id);
      if(!row)return [{affectedRows:0}];Object.assign(row,{reference_report,updated_ms});return [{affectedRows:1}];
    }
    throw new Error(`Unhandled mock query: ${text}`);
  }
}

function snapshot({dangerous=false}={}) {
  return validateSnapshot({version:1,guildId,capturedBy:actorId,createdAt:Date.now()-1000,guild:{name:'Private guild configuration'},
    roles:[{id:guildId,name:'@everyone',permissions:'0',managed:false,everyone:true},
      {id:roleId,name:'Members',permissions:dangerous?String(Permission.Administrator):'0',managed:false,everyone:false}],
    channels:[{id:channelId,type:0,name:'private-channel',parentId:null,permissionOverwrites:[
      {id:guildId,type:0,allow:'0',deny:String(Permission.ViewChannel)},
      {id:roleId,type:0,allow:String(Permission.ViewChannel),deny:'0'}]}],warnings:[],excluded:['Message history']});
}
async function fixture(options={}) {
  const db=new MemoryDatabase(),source=snapshot(options),current=validateSnapshot({...source,roles:[source.roles[0]],channels:[]});
  const saved=await saveSnapshot(db,source,actorId,'Private snapshot',keyring),safety=await saveSnapshot(db,current,actorId,'Safety snapshot',keyring);
  const plan=buildRestorePlan(source,current),record=await createRestorePlan(db,guildId,saved.id,actorId,plan,keyring,{safetySnapshotId:safety.id});
  const action=plan.actions.find(action=>action.kind==='role_create');
  const read=()=>getRestorePlan(db,guildId,record.id,keyring);
  const apply=async()=>{
    await setActionStatus(db,guildId,record.id,action.id,'running');
    await commitApplied(db,guildId,record.id,action.id,{targetId:newRoleId,mapping:{kind:'role',oldId:roleId,newId:newRoleId},
      details:{confirmedFingerprint:fingerprint(action.after),positionsRestored:false}},keyring);
  };
  return {db,source,current,saved,safety,plan,record,action,read,apply};
}

test('snapshot identity, actor, key and capture time are authenticated while summary is derived',async()=>{
  const f=await fixture();const row=f.db.snapshots.find(row=>row.id===f.saved.id);
  assert.equal(row.created_ms,f.source.createdAt);
  row.summary=JSON.stringify({roles:999999});
  assert.equal((await getSnapshot(f.db,guildId,f.saved.id,keyring)).summary.roles,2);
  for(const [field,value] of [['actor_id',newRoleId],['created_ms',f.source.createdAt+1],['key_id','different']]) {
    const before=row[field];row[field]=value;
    await assert.rejects(getSnapshot(f.db,guildId,f.saved.id,keyring),/authenticated metadata/);row[field]=before;
  }
});

test('plan metadata is authenticated against encrypted snapshot IDs, authority and review window',async()=>{
  const f=await fixture(),row=f.db.plans[0],genuine=await f.read();
  assert.equal(genuine.actorId,actorId);assert.equal(row.created_ms,f.plan.createdAt);
  for(const [field,value] of [['snapshot_id',randomUUID()],['safety_snapshot_id',randomUUID()],['actor_id',newRoleId],
    ['created_ms',row.created_ms+1],['expires_ms',row.expires_ms+1]]) {
    const before=row[field];row[field]=value;await assert.rejects(f.read(),/authenticated/);row[field]=before;
  }
});

test('action identities, ordinals, kinds and original blocked decisions cannot be replaced',async()=>{
  for(const change of [
    f=>{f.db.actions[0].id=randomUUID();},f=>{f.db.actions[0].ordinal=100;},
    f=>{f.db.actions[0].kind='channel_create';},f=>{f.db.actions[0].old_id=newRoleId;},
    f=>{f.db.actions.pop();},f=>{f.db.actions[0].status='planned';}
  ]) {
    const f=await fixture();change(f);await assert.rejects(f.read(),/authenticated/);
  }
  const blocked=await fixture({dangerous:true});
  blocked.db.actions.find(action=>action.id===blocked.action.id).status='planned';
  await assert.rejects(blocked.read(),/authenticated/);
});

test('plaintext applied status and redirected unresolved or existing mappings have no authority',async()=>{
  for(const change of [
    f=>{f.db.actions.find(row=>row.id===f.action.id).status='applied';},
    f=>{Object.assign(f.db.mappings.find(row=>row.old_id===roleId),{status:'created',new_id:newRoleId});},
    f=>{Object.assign(f.db.mappings.find(row=>row.old_id===roleId),{status:'existing',new_id:roleId});},
    f=>{f.db.mappings.find(row=>row.old_id===guildId).new_id=newRoleId;},
    f=>{f.db.mappings.pop();}
  ]) {const f=await fixture();change(f);await assert.rejects(f.read(),/authenticated/);}
});

test('authenticated applied outcomes bind exact targets, mapped IDs, fingerprint and journal clocks',async()=>{
  const f=await fixture();await f.apply();
  const row=f.db.actions.find(row=>row.id===f.action.id),mapping=f.db.mappings.find(row=>row.old_id===roleId);
  const restored=await f.read();assert.equal(restored.actions.find(action=>action.id===f.action.id).targetId,newRoleId);
  assert.equal(restored.mappings.find(item=>item.oldId===roleId).newId,newRoleId);
  assert.ok(parse(row.details).authenticatedReceipt);assert.equal(row.updated_ms,mapping.updated_ms);
  for(const change of [
    ()=>{row.target_id=newChannelId;},()=>{mapping.new_id=newChannelId;},()=>{row.updated_ms++;},()=>{mapping.updated_ms++;},
    ()=>{mapping.status='unresolved';mapping.new_id=null;},
    ()=>{const details=parse(row.details);delete details.authenticatedReceipt;row.details=JSON.stringify(details);},
    ()=>{const details=parse(row.details);details.confirmedFingerprint='0'.repeat(64);row.details=JSON.stringify(details);}
  ]) {
    const beforeRow=copy(row),beforeMapping=copy(mapping);change();
    await assert.rejects(f.read(),/authenticated/);Object.assign(row,beforeRow);Object.assign(mapping,beforeMapping);
  }
});

test('copying another action or plan receipt cannot authorize a mapped target',async()=>{
  const first=await fixture();await first.apply();const receipt=first.db.actions.find(row=>row.id===first.action.id).details;
  const second=await fixture();await second.apply();
  second.db.actions.find(row=>row.id===second.action.id).details=receipt;
  await assert.rejects(second.read(),/authenticated/);
});

test('commit requires keys and the reviewed mapping/fingerprint before writing a result',async()=>{
  const f=await fixture();await setActionStatus(f.db,guildId,f.record.id,f.action.id,'running');
  const options={targetId:newRoleId,mapping:{kind:'role',oldId:roleId,newId:newRoleId},details:{confirmedFingerprint:fingerprint(f.action.after)}};
  await assert.rejects(commitApplied(f.db,guildId,f.record.id,f.action.id,options),/authenticated|configuration/);
  await assert.rejects(commitApplied(f.db,guildId,f.record.id,f.action.id,{...options,mapping:{...options.mapping,oldId:channelId}},keyring),/mapping/);
  await assert.rejects(commitApplied(f.db,guildId,f.record.id,f.action.id,{...options,details:{confirmedFingerprint:'0'.repeat(64)}},keyring),/fingerprint/);
  assert.equal((await f.read()).actions.find(action=>action.id===f.action.id).status,'running');
});

test('mapping persistence failure rolls back the authenticated applied result atomically',async()=>{
  const f=await fixture();await setActionStatus(f.db,guildId,f.record.id,f.action.id,'running');f.db.failMapping=true;
  await assert.rejects(commitApplied(f.db,guildId,f.record.id,f.action.id,{targetId:newRoleId,
    mapping:{kind:'role',oldId:roleId,newId:newRoleId},details:{confirmedFingerprint:fingerprint(f.action.after)}},keyring),/mapping is unavailable/);
  const restored=await f.read();assert.equal(restored.actions.find(action=>action.id===f.action.id).status,'running');
  assert.equal(restored.mappings.find(mapping=>mapping.oldId===roleId).newId,null);
});

test('a later error cannot erase an applied receipt after an uncertain commit acknowledgement',async()=>{
  const f=await fixture();await f.apply();
  await setActionStatus(f.db,guildId,f.record.id,f.action.id,'review',{error:'Commit acknowledgement was lost'});
  assert.equal((await f.read()).actions.find(action=>action.id===f.action.id).status,'applied');
  await assert.rejects(setActionStatus(f.db,guildId,f.record.id,f.action.id,'applied'),/authenticated commit/);
});

test('reference repair reports are encrypted, authenticated and bound to completed result state',async()=>{
  const f=await fixture();await f.apply();
  await assert.rejects(setReferenceReport(f.db,guildId,f.record.id,[],keyring),/completed/);
  for(const action of f.db.actions) if(action.status==='planned')await setActionStatus(f.db,guildId,f.record.id,action.id,'blocked',{error:'Manual fixture review'});
  await setPlanStatus(f.db,guildId,f.record.id,'completed');
  const report=[{field:'unverified_role_id',status:'updated',from:roleId,to:newRoleId}];
  await setReferenceReport(f.db,guildId,f.record.id,report,keyring);
  assert.deepEqual((await f.read()).referenceReport,report);
  const row=f.db.plans[0],saved=row.reference_report;assert.ok(!saved.includes('unverified_role_id'));
  row.reference_report=JSON.stringify(report);await assert.rejects(f.read(),/authenticated/);row.reference_report=saved;
  const details=parse(f.db.actions.find(action=>action.id===f.action.id).details),original=copy(details);
  details.positionsRestored=true;f.db.actions.find(action=>action.id===f.action.id).details=JSON.stringify(details);
  await assert.rejects(f.read(),/authenticated/);f.db.actions.find(action=>action.id===f.action.id).details=JSON.stringify(original);
  assert.deepEqual((await f.read()).referenceReport,report);
});
