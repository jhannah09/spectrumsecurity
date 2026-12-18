import test from 'node:test';
import assert from 'node:assert/strict';
import {AuditLogEvent} from 'discord.js';
import {sealRecovery} from '../src/recovery/crypto.js';
import {isExpectedChannelCreate} from '../src/discord/expected-channel-create.js';

const guildId='123456789012345678',botId='223456789012345678',ownerId='323456789012345678';
const channelId='423456789012345678',otherId='523456789012345678',oldId='623456789012345678';
const setupId='11111111-1111-4111-8111-111111111111',planId='22222222-2222-4222-8222-222222222222';
const actionId='33333333-3333-4333-8333-333333333333',now=1_800_000_000_000;
const keyring={activeKeyId:'v1',keys:new Map([['v1',Buffer.alloc(32,19)]])};
const clone=value=>structuredClone(value);
function fixture(reason=`Spectrum Security security setup by ${ownerId}`) {
  const entry={id:'723456789012345678',executorId:botId,targetId:channelId,createdTimestamp:now,action:AuditLogEvent.ChannelCreate,reason};
  const event={id:`audit:${entry.id}`,guildId,actorId:botId,targetId:channelId,kind:'channel_create',occurredAt:now,
    details:{source:'audit',selfExecutor:true,auditAction:AuditLogEvent.ChannelCreate}};
  const guild={id:guildId,ownerId,client:{user:{id:botId}}};
  const state={journals:[],managed:[],plans:[],calls:[],lookups:[]};
  const db={execute:async(sql,args)=>{
    state.calls.push({sql,args});
    if(/FROM security_events\b/.test(sql))return [clone(state.journals)];
    if(/FROM guild_log_channel_plans\b/.test(sql))return [clone(state.plans)];
    if(/FROM guild_log_channels\b/.test(sql))return [clone(state.managed)];
    throw new Error('Unexpected query');
  }};
  const services={recoveryKeys:keyring,getRestorePlan:async(connection,gid,id,keys)=>{
    assert.equal(connection,db);assert.equal(gid,guildId);assert.equal(id,planId);assert.equal(keys,keyring);
    state.lookups.push({gid,id,keys});return clone(state.record);
  }};
  const journal=(type,details)=>({guild_id:guildId,actor_id:ownerId,event_type:type,details:JSON.stringify(details),created_ms:String(now)});
  const run=()=>isExpectedChannelCreate(event,entry,guild,db,services);
  return {entry,event,guild,state,db,services,journal,run};
}
function gate() {
  const f=fixture();f.state.journals=[f.journal('gate_initialized',{channelId})];return f;
}
function logs(parent=false,category='raid') {
  const f=fixture(parent?`Spectrum Security private log-channel setup requested by ${ownerId}`:
    `Spectrum Security ${category} audit log channel requested by ${ownerId}`);
  f.state.journals=[f.journal('auto_logs_setup',{created:5,reused:0,errors:[]})];
  f.state.managed=[{guild_id:guildId,category,channel_id:parent?otherId:channelId,parent_id:parent?channelId:otherId}];
  return f;
}
function quarantine() {
  const f=fixture(`Spectrum Security quarantine setup ${setupId}`);
  f.state.journals=[f.journal('quarantine_setup_progress',{setupId,phase:'info_created',channelId})];return f;
}
function recovery() {
  const f=fixture(`Spectrum Security recovery ${planId} ${actionId}`);
  f.state.record={id:planId,guildId,status:'completed',actorId:ownerId,
    plan:{version:1,guildId,actions:[{id:actionId,kind:'channel_create',objectType:'channel',oldId,before:null,
      after:{type:0,name:'restored',permissionOverwrites:[]},status:'planned'}],
      mappings:[{kind:'channel',oldId,newId:null,status:'unresolved'}]},
    actions:[{id:actionId,kind:'channel_create',oldId,targetId:channelId,status:'applied',updatedAt:now}],
    mappings:[{kind:'channel',oldId,newId:channelId,status:'created'}]};
  return f;
}

test('gate creation requires a matching owner journal, exact target and a narrow journal clock',async()=>{
  const f=gate();assert.equal(await f.run(),true);
  assert.equal(f.state.calls.length,1);
  assert.deepEqual(f.state.calls[0].args,[guildId,ownerId,'gate_initialized',(now-30000)/1000,(now+30000)/1000]);
  assert.match(f.state.calls[0].sql,/LIMIT 10/);
  for(const difference of [-30000,30000]) {
    const boundary=gate();boundary.state.journals[0].created_ms=now+difference;assert.equal(await boundary.run(),true);
  }
});

test('irrelevant actions and mismatched raw provenance never reach storage',async()=>{
  for(const mutate of [
    f=>{f.event.kind='channel_delete';},f=>{f.event.details.selfExecutor=false;},f=>{f.event.details.source='other';},
    f=>{f.event.guildId=otherId;},f=>{f.event.actorId=otherId;},f=>{f.entry.executorId=otherId;},
    f=>{f.entry.targetId=otherId;},f=>{f.entry.action=AuditLogEvent.ChannelDelete;},
    f=>{f.event.details.auditAction=AuditLogEvent.ChannelDelete;},f=>{f.event.id='audit:other';},
    f=>{f.entry.id='bad';},f=>{f.entry.createdTimestamp++;},f=>{f.entry.createdTimestamp=NaN;},
    f=>{f.entry.createdTimestamp=0;f.event.occurredAt=0;},f=>{f.entry.guildId=otherId;},
    f=>{f.entry.executor={id:otherId};},f=>{f.entry.target={id:otherId};},f=>{f.guild.client.user.id=otherId;},
    f=>{f.event.targetId='bad';},f=>{f.entry.reason=null;}
  ]) {const f=gate();mutate(f);assert.equal(await f.run(),false);assert.equal(f.state.calls.length,0);}
});

test('a reason prefix, unknown setup actor or unrelated journal cannot suppress an own create',async()=>{
  for(const reason of ['Spectrum Security security setup',`Spectrum Security security setup by ${ownerId} extra`,
    `Spectrum Security security setup by ${otherId}`,'Spectrum Security private log-channel setup requested by forged',
    `Spectrum Security all audit log channel requested by ${ownerId}`,`Spectrum Security arbitrary audit log channel requested by ${ownerId}`,
    'Spectrum Security quarantine setup forged','Spectrum Security recovery forged']) {
    const f=gate();f.entry.reason=reason;assert.equal(await f.run(),false);assert.equal(f.state.calls.length,0);
  }
  for(const mutate of [
    f=>{f.state.journals=[];},f=>{f.state.journals[0].guild_id=otherId;},f=>{f.state.journals[0].actor_id=otherId;},
    f=>{f.state.journals[0].event_type='auto_logs_setup';},f=>{f.state.journals[0].details=JSON.stringify({channelId:otherId});},
    f=>{f.state.journals[0].created_ms=now-30001;},f=>{f.state.journals[0].created_ms=now+30001;},
    f=>{f.state.journals[0].created_ms=NaN;},f=>{f.guild.ownerId=otherId;}
  ]) {const f=gate();mutate(f);assert.equal(await f.run(),false);}
});

test('managed log channels and their category require both an exact saved ID and a recent owner setup journal',async()=>{
  for(const parent of [false,true]) {
    const f=logs(parent);assert.equal(await f.run(),true);assert.equal(f.state.calls.length,2);
    assert.deepEqual(f.state.calls[0].args,parent?[guildId,channelId]:[guildId,'raid',channelId]);
    for(const mutate of [
      f=>{f.state.managed=[];},f=>{f.state.managed[0].guild_id=otherId;},f=>{f.state.managed[0].category='unknown';},
      f=>{f.state.managed[0][parent?'parent_id':'channel_id']=oldId;},f=>{f.state.journals=[];},
      f=>{f.state.journals[0].actor_id=otherId;},f=>{f.state.journals[0].created_ms=now-30001;}
    ]) {const invalid=logs(parent);mutate(invalid);assert.equal(await invalid.run(),false);}
  }
  for(const category of ['raid','spam','verification','join','antinuke'])assert.equal(await logs(false,category).run(),true);
  const wrongCategory=logs();wrongCategory.state.managed[0].category='spam';assert.equal(await wrongCategory.run(),false);
});

test('quarantine information creation binds the exact setup UUID, phase, owner and channel',async()=>{
  assert.equal(await quarantine().run(),true);
  for(const mutate of [
    f=>{f.state.journals[0].details=JSON.stringify({setupId:planId,phase:'info_created',channelId});},
    f=>{f.state.journals[0].details=JSON.stringify({setupId,phase:'info_creating',channelId});},
    f=>{f.state.journals[0].details=JSON.stringify({setupId,phase:'complete',channelId});},
    f=>{f.state.journals[0].details=JSON.stringify({setupId,phase:'info_created',channelId:otherId});},
    f=>{f.state.journals[0].actor_id=otherId;},f=>{f.state.journals[0].created_ms=now+30001;}
  ]) {const f=quarantine();mutate(f);assert.equal(await f.run(),false);}
});

test('recovery creation needs an authenticated applied action and its exact confirmed new mapping',async()=>{
  const f=recovery();assert.equal(await f.run(),true);assert.equal(f.state.lookups.length,1);assert.equal(f.state.calls.length,0);
  for(const mutate of [
    f=>{f.state.record.id=setupId;},f=>{f.state.record.guildId=otherId;},f=>{f.state.record.plan.guildId=otherId;},
    f=>{f.state.record.status='draft';},f=>{f.state.record.plan.actions[0].kind='channel_update';},
    f=>{f.state.record.plan.actions[0].objectType='role';},f=>{f.state.record.plan.actions[0].before={};},
    f=>{f.state.record.plan.actions[0].status='blocked';},f=>{f.state.record.actions[0].status='running';},
    f=>{f.state.record.actions[0].oldId=otherId;},f=>{f.state.record.actions[0].targetId=otherId;},
    f=>{f.state.record.actions[0].updatedAt=now-30001;},f=>{f.state.record.actions[0].updatedAt=NaN;},
    f=>{f.state.record.mappings[0].newId=otherId;},f=>{f.state.record.mappings[0].status='unresolved';},
    f=>{f.state.record.plan.mappings[0].status='existing';},f=>{f.state.record.plan.mappings[0].newId=channelId;},
    f=>{f.state.record.actions.push(clone(f.state.record.actions[0]));},
    f=>{f.state.record.plan.actions.push(clone(f.state.record.plan.actions[0]));},
    f=>{f.state.record.mappings.push(clone(f.state.record.mappings[0]));}
  ]) {const invalid=recovery();mutate(invalid);assert.equal(await invalid.run(),false);}
  const noKeys=recovery();delete noKeys.services.recoveryKeys;assert.equal(await noKeys.run(),false);assert.equal(noKeys.state.lookups.length,0);
});

test('missing recovery plans are ordinary evidence; database or authentication failures surface to retain detection',async()=>{
  const missing=recovery();missing.services.getRestorePlan=async()=>{throw new Error('Restore plan not found in this server');};
  assert.equal(await missing.run(),false);
  const auth=recovery();auth.services.getRestorePlan=async()=>{throw new Error('Restore plan state could not be authenticated');};
  await assert.rejects(auth.run(),/authenticated/);
  const db=gate();db.db.execute=async()=>{throw new Error('Database unavailable');};await assert.rejects(db.run(),/Database unavailable/);
  const malformed=gate();malformed.state.journals[0].details='invalid JSON';await assert.rejects(malformed.run(),/JSON|Unexpected/);
});

test('default recovery lookup authenticates encrypted contents rather than trusting plaintext applied fields',async()=>{
  const f=recovery(),envelope=sealRecovery({version:1,guildId},{purpose:'plan',guildId,id:planId},keyring);
  const ciphertext=Buffer.from(envelope.ciphertext,'base64');ciphertext[0]^=1;envelope.ciphertext=ciphertext.toString('base64');
  delete f.services.getRestorePlan;
  f.db.execute=async(sql,args)=>{
    assert.match(sql,/^SELECT \* FROM recovery_restore_plans/);assert.deepEqual(args,[guildId,planId]);
    return [[{id:planId,guild_id:guildId,status:'completed',payload:Buffer.from(JSON.stringify(envelope))}]];
  };
  await assert.rejects(f.run(),/authenticated/);
});


test('automatic log setup exemptions bind the exact durable creation receipt, category, owner and target',async()=>{
  for(const category of ['__parent','moderation','join','ban','quarantine','unban','detection']) {
    const f=fixture(`Spectrum Security log setup ${setupId} ${category}`);
    const row={id:setupId,guild_id:guildId,category,owner_id:ownerId,status:'applied',channel_id:channelId,created_ms:now-1000,updated_ms:now};
    f.state.plans=[row];assert.equal(await f.run(),true);
    for(const patch of [{channel_id:otherId},{guild_id:otherId},{owner_id:otherId},{status:'running'},{status:'review'},
      {category:'other'},{id:actionId},{updated_ms:now-30_001}]) {
      f.state.plans=[{...row,...patch}];assert.equal(await f.run(),false);
    }
  }
});
