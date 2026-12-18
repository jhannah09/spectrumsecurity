import test from 'node:test';
import assert from 'node:assert/strict';
import {ChannelType,PermissionFlagsBits as P} from 'discord.js';
import {repairSentinelReferences,requireRecoveryOwner,recoveryReport} from '../src/recovery/service.js';
import {DEFAULT_POLICY} from '../src/core/defense-policy.js';

const guildId='123456789012345678',ownerId='223456789012345678',botId='323456789012345678';
const planId='11111111-1111-4111-8111-111111111111';
const keyring={activeKeyId:'v1',keys:new Map([['v1',Buffer.alloc(32,23)]])};
const ids={u:'400000000000000001',v:'400000000000000002',verify:'400000000000000003',alert:'400000000000000004',parent:'400000000000000005',
  newU:'500000000000000001',newV:'500000000000000002',newVerify:'500000000000000003',newAlert:'500000000000000004',newParent:'500000000000000005',
  other:'600000000000000001',otherRole:'600000000000000002'};
const clone=value=>structuredClone(value);
function fixture() {
  const calls=[],writes=[],everyone={id:guildId},me={id:botId};
  const role=id=>({id,editable:true,managed:false,permissions:{bitfield:0n}});
  const roles=new Map([ids.u,ids.v,ids.newU,ids.newV,ids.otherRole].map(id=>[id,role(id)]));
  const channels=new Map();
  for(const id of [ids.verify,ids.alert,ids.newVerify,ids.newAlert,ids.other]) channels.set(id,{id,guildId,type:ChannelType.GuildText,
    permissionsFor:subject=>({has:()=>subject===everyone?false:true})});
  channels.set(ids.parent,{id:ids.parent,guildId,type:ChannelType.GuildCategory});
  channels.set(ids.newParent,{id:ids.newParent,guildId,type:ChannelType.GuildCategory});
  const guild={id:guildId,ownerId,fetch:async()=>{calls.push('owner:fresh');return guild;},
    roles:{everyone,fetch:async()=>{calls.push('roles:fresh');return roles;}},
    members:{fetchMe:async options=>{assert.equal(options.force,true);calls.push('me:fresh');return me;}},
    channels:{fetch:async(id,options)=>{assert.equal(typeof id,'string');assert.equal(options.force,true);calls.push(`channel:${id}`);return channels.get(id);}}};
  Object.defineProperty(guild.members,'fetch',{get(){throw new Error('Recovery reference repair must not inspect or assign member roles');}});
  const baseline={gate:{unverified_role_id:ids.u,verified_role_id:ids.v,verification_channel_id:ids.verify,alert_channel_id:ids.alert},
    routes:[{category:'raid',channel_id:ids.alert}],logs:[{category:'raid',channel_id:ids.alert,parent_id:ids.parent}],defenseAlertId:ids.alert};
  const state={gate:clone(baseline.gate),routes:clone(baseline.routes),logs:clone(baseline.logs),
    policy:{...DEFAULT_POLICY,mode:'enforce',joinThreshold:43,alertChannelId:ids.alert},report:null,onBegin:null,failReport:false};
  const mappings=[['role','u','newU'],['role','v','newV'],['channel','verify','newVerify'],['channel','alert','newAlert'],['channel','parent','newParent']]
    .map(([kind,old,newId])=>({kind,oldId:ids[old],newId:ids[newId],status:'created'}));
  const record={id:planId,guildId,status:'completed',plan:{sentinelReferences:baseline},mappings,referenceReport:null};
  const db={beginTransaction:async()=>{calls.push('transaction:begin');await state.onBegin?.();},
    commit:async()=>calls.push('transaction:commit'),rollback:async()=>calls.push('transaction:rollback'),
    execute:async(sql,args)=>{
      calls.push(sql);
      if(sql.startsWith('SELECT * FROM guild_security'))return [[clone(state.gate)]];
      if(sql.startsWith('UPDATE guild_security')) {
        const field=/SET (\w+)=/.exec(sql)[1];assert.ok(Object.keys(baseline.gate).includes(field));
        assert.equal(args[1],guildId);writes.push({kind:'gate',field,args});
        if(state.gate[field]!==args[2])return [{affectedRows:0}];state.gate[field]=args[0];return [{affectedRows:1}];
      }
      if(sql.startsWith('SELECT channel_id FROM guild_alert_channels')) {
        assert.match(sql,/FOR UPDATE$/);assert.equal(args[0],guildId);
        return [[...state.routes.filter(row=>row.category===args[1]&&row.channel_id===args[2])][0]].filter(Boolean).length?
          [[state.routes.find(row=>row.category===args[1]&&row.channel_id===args[2])]]:[[]];
      }
      if(sql.startsWith('INSERT IGNORE INTO guild_alert_channels')) {
        assert.equal(args[0],guildId);writes.push({kind:'route-insert',args});
        if(!state.routes.some(row=>row.category===args[1]&&row.channel_id===args[2]))state.routes.push({category:args[1],channel_id:args[2]});
        return [{affectedRows:1}];
      }
      if(sql.startsWith('DELETE FROM guild_alert_channels')) {
        assert.equal(args[0],guildId);writes.push({kind:'route-delete',args});
        state.routes=state.routes.filter(row=>!(row.category===args[1]&&row.channel_id===args[2]));return [{affectedRows:1}];
      }
      if(sql.startsWith('UPDATE guild_log_channels')) {
        assert.equal(args[2],guildId);writes.push({kind:'logs',args});
        const row=state.logs.find(item=>item.category===args[3]&&item.channel_id===args[4]&&item.parent_id===args[5]);
        if(!row)return [{affectedRows:0}];row.channel_id=args[0];row.parent_id=args[1];return [{affectedRows:1}];
      }
      if(sql.startsWith('UPDATE defense_guilds')) {
        assert.match(sql,/JSON_SET\(policy,'\$\.alertChannelId',\?\)/);
        assert.match(sql,/JSON_UNQUOTE\(JSON_EXTRACT\(policy,'\$\.alertChannelId'\)\)=\?/);
        assert.equal(args[2],guildId);writes.push({kind:'defense',sql,args});
        if(state.policy.alertChannelId!==args[3])return [{affectedRows:0}];state.policy.alertChannelId=args[0];return [{affectedRows:1}];
      }
      if(sql.startsWith('UPDATE recovery_restore_plans')) {
        if(state.failReport)throw new Error('Report persistence unavailable');
        writes.push({kind:'report',sql,args});state.report=args[0];return [{affectedRows:1}];
      }
      if(sql.startsWith('INSERT INTO security_events')) {writes.push({kind:'audit',args});assert.equal(args[0],guildId);return [{affectedRows:1}];}
      throw new Error(`Unexpected reference-repair query: ${sql}`);
    }};
  const services={getRestorePlan:async(database,id,pid,keys)=>{
    assert.equal(database,db);assert.equal(id,guildId);assert.equal(pid,planId);assert.equal(keys,keyring);return record;},
    defenseConfig:async(id,database)=>{assert.equal(id,guildId);assert.equal(database,db);return {policy:clone(state.policy)};},
    setReferenceReport:async(database,id,pid,results,keys)=>{
      assert.equal(database,db);assert.equal(id,guildId);assert.equal(pid,planId);assert.equal(keys,keyring);
      if(state.failReport)throw new Error('Report persistence unavailable');
      writes.push({kind:'report',results:clone(results)});state.report=clone(results);
    },
    listAlertRoutes:async(id,options)=>{assert.equal(id,guildId);assert.equal(options.refresh,true);calls.push('routes:refreshed');return state.routes;}};
  const run=()=>repairSentinelReferences(db,guild,planId,ownerId,keyring,services);
  return {calls,writes,state,baseline,record,mappings,guild,roles,channels,db,services,run,everyone};
}

test('reference repair remaps only reviewed IDs and preserves policy fields without assigning member roles',async()=>{
  const f=fixture(),result=await f.run();
  assert.equal(f.state.gate.unverified_role_id,ids.newU);assert.equal(f.state.gate.verified_role_id,ids.newV);
  assert.equal(f.state.gate.verification_channel_id,ids.newVerify);assert.equal(f.state.gate.alert_channel_id,ids.newAlert);
  assert.deepEqual(f.state.routes,[{category:'raid',channel_id:ids.newAlert}]);
  assert.deepEqual(f.state.logs,[{category:'raid',channel_id:ids.newAlert,parent_id:ids.newParent}]);
  assert.equal(f.state.policy.alertChannelId,ids.newAlert);assert.equal(f.state.policy.mode,'enforce');assert.equal(f.state.policy.joinThreshold,43);
  assert.ok(result.every(item=>item.status==='repaired'));assert.ok(f.writes.some(item=>item.kind==='report'));
  assert.ok(f.calls.indexOf('transaction:begin')<f.calls.indexOf('transaction:commit'));
  assert.equal(f.calls.at(-1),'routes:refreshed');
});
test('changed owner references, removed routes and edited managed-log mappings remain untouched',async()=>{
  const f=fixture();f.state.gate.verification_channel_id=ids.other;f.state.routes=[];
  f.state.logs[0].channel_id=ids.other;f.state.policy.alertChannelId=ids.other;
  const result=await f.run();
  assert.equal(f.state.gate.verification_channel_id,ids.other);assert.deepEqual(f.state.routes,[]);
  assert.equal(f.state.logs[0].channel_id,ids.other);assert.equal(f.state.policy.alertChannelId,ids.other);
  assert.ok(result.some(item=>item.reference==='verification_channel_id'&&item.status==='conflict'));
  assert.ok(result.some(item=>item.reference==='route:raid'&&item.status==='preserved-owner-removal'));
  assert.ok(result.some(item=>item.reference==='log:raid'&&item.status==='conflict'));
  assert.ok(result.some(item=>item.reference==='defense-alert'&&item.status==='conflict'));
});
test('compare-and-swap predicates preserve changes arriving after preflight and do not replace unrelated policy fields',async()=>{
  const f=fixture();f.state.onBegin=()=>{
    f.state.gate.verification_channel_id=ids.other;f.state.policy.joinThreshold=99;f.state.policy.nukeScore=77;
  };
  const result=await f.run();
  assert.equal(f.state.gate.verification_channel_id,ids.other);
  assert.ok(result.some(item=>item.reference==='verification_channel_id'&&item.status==='conflict'));
  assert.equal(f.state.policy.alertChannelId,ids.newAlert);assert.equal(f.state.policy.joinThreshold,99);assert.equal(f.state.policy.nukeScore,77);
  const race=fixture();race.state.onBegin=()=>{race.state.policy.alertChannelId=ids.other;};
  const raced=await race.run();assert.equal(race.state.policy.alertChannelId,ids.other);
  assert.ok(raced.some(item=>item.reference==='defense-alert'&&item.status==='conflict'));
});
test('gate-role references are not repaired when either restored role is privileged or unmanageable',async()=>{
  for(const mutate of [
    f=>{f.roles.get(ids.newU).permissions.bitfield=P.Administrator;},
    f=>{f.roles.get(ids.newV).managed=true;},
    f=>{f.roles.get(ids.newV).editable=false;},
    f=>{f.roles.delete(ids.newV);},
  ]) {
    const f=fixture();mutate(f);const result=await f.run();
    assert.equal(f.state.gate.unverified_role_id,ids.u);assert.equal(f.state.gate.verified_role_id,ids.v);
    assert.ok(result.some(item=>item.reference==='unverified_role_id'&&item.status==='conflict'));
    assert.ok(result.some(item=>item.reference==='verified_role_id'&&item.status==='conflict'));
  }
});
test('public or unusable alert targets remain unresolved without dropping their prior references',async()=>{
  const f=fixture();f.channels.get(ids.newAlert).permissionsFor=subject=>({has:()=>subject===f.everyone});
  const result=await f.run();
  assert.equal(f.state.gate.alert_channel_id,ids.alert);assert.equal(f.state.policy.alertChannelId,ids.alert);
  assert.deepEqual(f.state.routes,[{category:'raid',channel_id:ids.alert}]);assert.equal(f.state.logs[0].channel_id,ids.alert);
  for(const reference of ['alert_channel_id','route:raid','log:raid','defense-alert'])
    assert.ok(result.some(item=>item.reference===reference&&item.status==='conflict'));
  assert.equal(f.state.gate.verification_channel_id,ids.newVerify);
});
test('unselected and non-created mappings cannot alter bot configuration',async()=>{
  const f=fixture();f.record.mappings=f.mappings.filter(item=>item.oldId===ids.verify);
  f.record.mappings.push({kind:'role',oldId:ids.u,newId:ids.newU,status:'unresolved'});
  await f.run();
  assert.equal(f.state.gate.verification_channel_id,ids.newVerify);assert.equal(f.state.gate.unverified_role_id,ids.u);
  assert.equal(f.state.gate.verified_role_id,ids.v);assert.equal(f.state.policy.alertChannelId,ids.alert);
  assert.deepEqual(f.state.routes,f.baseline.routes);assert.deepEqual(f.state.logs,f.baseline.logs);
});
test('owner freshness, incomplete plans and existing reports stop repair before writes',async()=>{
  const changed=fixture();changed.guild.fetch=async()=>({...changed.guild,ownerId:ids.other});
  await assert.rejects(changed.run(),/current server owner/);assert.equal(changed.writes.length,0);
  const incomplete=fixture();incomplete.record.status='review';
  assert.deepEqual(await incomplete.run(),[{status:'deferred',reason:'Restore plan is not complete'}]);assert.equal(incomplete.writes.length,0);
  const done=fixture();done.record.referenceReport=[{reference:'already-reviewed',status:'repaired'}];
  assert.deepEqual(await done.run(),done.record.referenceReport);assert.equal(done.writes.length,0);
});
test('reference-report persistence failure rolls back the transaction and cannot claim completion',async()=>{
  const f=fixture();f.state.failReport=true;
  await assert.rejects(f.run(),/Report persistence unavailable/);
  assert.ok(f.calls.includes('transaction:rollback'));assert.ok(!f.calls.includes('transaction:commit'));
  assert.ok(!f.calls.includes('routes:refreshed'));
});
test('recovery reports account for every planned object with its durable result and mappings',()=>{
  const record={id:planId,guildId,status:'completed',snapshotId:'snapshot',safetySnapshotId:'safety',createdAt:1,expiresAt:2,
    plan:{options:{mode:'missing'},warnings:['Review access'],unsupported:['Messages'],
      actions:[{id:'one',kind:'role_create'},{id:'two',kind:'channel_create'}]},
    actions:[{id:'one',status:'applied',targetId:ids.newU},{id:'two',status:'blocked',error:'Missing dependency'}],
    mappings:[{kind:'role',oldId:ids.u,newId:ids.newU,status:'created'}],referenceReport:[]};
  const report=recoveryReport(record);
  assert.deepEqual(report.counts,{applied:1,blocked:1});assert.equal(report.actions.length,2);
  assert.equal(report.actions[1].result.error,'Missing dependency');assert.deepEqual(report.mappings,record.mappings);
});
