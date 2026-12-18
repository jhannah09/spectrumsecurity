import test from 'node:test';
import assert from 'node:assert/strict';
import {activateRaid,stopRaid,createRaidMonitor,expireRaidStates} from '../src/security/raid.js';
import {isActiveRaid} from '../src/security/raid-policy.js';
import {JoinCohort} from '../src/security/join-cohort.js';

const now=1_800_000_000_000;
function fixture() {
  const calls=[];
  let state=null;
  const config={enabled:1,raid_enabled:1,raid_mode:'enforce',raid_join_threshold:10,
    raid_young_threshold:5,raid_window_seconds:10,raid_young_age_days:3,raid_duration_seconds:300};
  const db={
    beginTransaction:async()=>calls.push('begin'),commit:async()=>calls.push('commit'),rollback:async()=>calls.push('rollback'),
    execute:async(sql,params=[])=>{
      if(sql.startsWith('SELECT * FROM guild_security')) return [[config]];
      if(sql.startsWith('SELECT * FROM raid_states')) return [[state].filter(Boolean)];
      if(sql.startsWith('INSERT INTO raid_states')) {
        calls.push(`state:${params[1]}`);
        state={guild_id:params[0],status:params[1],expires_ms:params[2],pause_owned:0,expected_invites_until_ms:null};
        return [{affectedRows:1}];
      }
      if(sql.startsWith('INSERT INTO security_events')) {calls.push(`audit:${params[2]}`);return [{affectedRows:1}];}
      if(sql.startsWith('UPDATE raid_states SET status=?')) {
        calls.push(`state:${params[0]}`);
        Object.assign(state,{status:params[0],pause_owned:params[1],expected_invites_until_ms:params[2]});
        return [{affectedRows:1}];
      }
      if(sql.startsWith("UPDATE raid_states SET status='ended'")) {calls.push('state:ended');state.status='ended';return [{affectedRows:1}];}
      throw new Error('Unexpected SQL');
    }
  };
  const guild={id:'123456789012345678',members:{fetchMe:async options=>{
    assert.equal(options.force,true);calls.push('fetchMe');return {permissions:{has:()=>true}};
  }},client:{rest:{get:async()=>{calls.push('GET');return {};},put:async(path,options)=>{
    assert.equal(state.status,'planned');assert.ok(calls.indexOf('commit')<calls.indexOf('PUT')||!calls.includes('PUT'));
    calls.push('PUT');return {invites_disabled_until:options.body.invites_disabled_until};
  }}}};
  const services={now:()=>now,alert:async()=>calls.push('alert'),log:()=>{},
    withGuildLock:async(id,callback,options)=>{assert.equal(id,guild.id);assert.equal(options.priority,80);calls.push('lock');return callback(db);}};
  return {calls,db,guild,services,config,getState:()=>state,setState:s=>{state=s;}};
}
test('raid hold and audit commit before the first Discord mutation',async()=>{
  const f=fixture();
  const result=await activateRaid(f.guild,{},f.services);
  assert.equal(result.kind,'active');assert.equal(result.pauseOwned,true);
  assert.ok(f.calls.indexOf('state:planned')<f.calls.indexOf('audit:raid_planned'));
  assert.ok(f.calls.indexOf('audit:raid_planned')<f.calls.indexOf('commit'));
  assert.ok(f.calls.indexOf('commit')<f.calls.indexOf('PUT'));
  assert.equal(isActiveRaid(f.getState(),now),true);
});
test('database write or commit failure prevents invite mutation',async()=>{
  for(const phase of ['insert','audit','commit']) {
    const f=fixture(),execute=f.db.execute;
    f.db.execute=async(sql,params)=>{
      if((phase==='insert'&&sql.startsWith('INSERT INTO raid_states'))||
        (phase==='audit'&&sql.startsWith('INSERT INTO security_events'))) throw new Error('DB unavailable');
      return execute(sql,params);
    };
    if(phase==='commit') f.db.commit=async()=>{throw new Error('DB unavailable');};
    await assert.rejects(activateRaid(f.guild,{},f.services),/DB unavailable/);
    assert.equal(f.calls.includes('PUT'),false);assert.equal(f.calls.includes('fetchMe'),false);
  }
});
test('observe records evidence without API calls or verification holds',async()=>{
  const f=fixture();
  const result=await activateRaid(f.guild,{observe:true},f.services);
  assert.equal(result.kind,'observed');assert.equal(isActiveRaid(f.getState(),now),false);
  assert.equal(f.calls.includes('fetchMe'),false);assert.equal(f.calls.includes('GET'),false);assert.equal(f.calls.includes('PUT'),false);
});
test('API failures and missing permissions preserve the committed degraded local hold',async()=>{
  for(const failure of ['request','permission']) {
    const f=fixture();
    if(failure==='request') f.guild.client.rest.put=async()=>{f.calls.push('PUT');throw new Error('Uncertain network response');};
    else f.guild.members.fetchMe=async()=>({permissions:{has:()=>false}});
    const result=await activateRaid(f.guild,{},f.services);
    assert.equal(result.kind,'degraded');assert.equal(isActiveRaid(f.getState(),now),true);
    assert.equal(f.getState().pause_owned,0);
  }
});
test('external invite pauses are preserved, and stopping never sends a remote clear',async()=>{
  const f=fixture();
  f.guild.client.rest.get=async()=>({incidents_data:{invites_disabled_until:new Date(now+600_000).toISOString()}});
  await activateRaid(f.guild,{},f.services);
  assert.equal(f.calls.includes('PUT'),false);assert.equal(f.getState().pause_owned,0);
  const saved=f.getState().expected_invites_until_ms;
  const result=await stopRaid(f.guild,{db:f.db},f.services);
  assert.equal(result.kind,'ended');assert.match(result.message,/left unchanged/);
  assert.equal(f.getState().expected_invites_until_ms,saved);assert.equal(f.calls.includes('PUT'),false);
});
test('owned pause metadata remains available after local stop and automatic expiry',async()=>{
  const f=fixture();await activateRaid(f.guild,{},f.services);
  const saved=f.getState().expected_invites_until_ms;
  await stopRaid(f.guild,{db:f.db},f.services);
  assert.equal(f.getState().pause_owned,1);assert.equal(f.getState().expected_invites_until_ms,saved);
  assert.equal(f.calls.filter(c=>c==='PUT').length,1);
  const queries=[];
  assert.equal(await expireRaidStates({execute:async(sql,params)=>{queries.push(sql);assert.deepEqual(params,[now,now]);return [{affectedRows:2}];}},now),2);
  assert.equal(queries[0].includes('pause_owned='),false);
});
test('automatic response rereads enabled state, mode and cohort thresholds inside the shared lock',async()=>{
  const f=fixture(),snapshot=()=>({joins:10,youngJoins:5});
  f.config.raid_enabled=0;
  assert.equal((await activateRaid(f.guild,{automatic:true,cohortSnapshot:snapshot},f.services)).kind,'disabled');
  assert.equal(f.calls.includes('PUT'),false);
  f.config.raid_enabled=1;f.config.raid_join_threshold=20;
  assert.equal((await activateRaid(f.guild,{automatic:true,cohortSnapshot:snapshot},f.services)).kind,'below_threshold');
  f.config.raid_join_threshold=10;f.config.raid_mode='observe';
  assert.equal((await activateRaid(f.guild,{automatic:true,cohortSnapshot:snapshot,observe:false},f.services)).kind,'observed');
  assert.equal(f.calls.includes('PUT'),false);
  f.config.raid_mode='enforce';
  assert.equal((await activateRaid(f.guild,{automatic:true,cohortSnapshot:snapshot},f.services)).kind,'active');
});
test('supplied connection avoids recursive locking and active holds suppress repeated mutations',async()=>{
  const f=fixture();f.services.withGuildLock=()=>{throw new Error('Nested lock');};
  await activateRaid(f.guild,{db:f.db},f.services);
  const result=await activateRaid(f.guild,{db:f.db},f.services);
  assert.equal(result.kind,'already');assert.equal(f.calls.filter(c=>c==='PUT').length,1);
});
test('distinct monitor cannot be triggered by duplicate events or one member rejoining',async()=>{
  const config={enabled:1,raid_enabled:1,raid_mode:'observe',raid_window_seconds:10,raid_young_age_days:3,
    raid_join_threshold:3,raid_young_threshold:2,raid_duration_seconds:300};
  let activations=0;
  const monitor=createRaidMonitor({now:()=>now,log:()=>{},activate:async(guild,options)=>{
    activations++;assert.equal(options.automatic,true);assert.equal(options.observe,true);
    assert.deepEqual(options.cohortSnapshot(config,now),{joins:3,youngJoins:3,capacityExceeded:false});
    return {kind:'observed',expiresAt:now+300_000};
  }});
  const member={id:'one',guild:{id:'guild'},joinedTimestamp:now,user:{createdTimestamp:now-86_400_000}};
  for(let i=0;i<10;i++) await monitor.onMemberRaidSignal({...member,joinedTimestamp:now+i},config);
  assert.equal(activations,0);
  await monitor.onMemberRaidSignal({...member,id:'two'},config);assert.equal(activations,0);
  await monitor.onMemberRaidSignal({...member,id:'three'},config);assert.equal(activations,1);
  await monitor.onMemberRaidSignal({...member,id:'four'},config);assert.equal(activations,1);
});
test('cohort capacity is logged explicitly and never converted to an invented trigger count',async()=>{
  const logs=[];let activations=0;
  const monitor=createRaidMonitor({cohorts:new JoinCohort({maxMembers:1}),now:()=>now,
    log:(level,event)=>logs.push(event),activate:async()=>{activations++;}});
  const config={enabled:1,raid_enabled:1,raid_window_seconds:10,raid_young_age_days:3,raid_join_threshold:3,raid_young_threshold:2};
  const member={id:'one',guild:{id:'guild'},joinedTimestamp:now,user:{createdTimestamp:now-86_400_000}};
  await monitor.onMemberRaidSignal(member,config);await monitor.onMemberRaidSignal({...member,id:'two'},config);
  assert.deepEqual(logs,['raid_counter_capacity']);assert.equal(activations,0);
});
test('observe cooldown cannot suppress a newly selected enforcement mode',async()=>{
  const config={enabled:1,raid_enabled:1,raid_mode:'observe',raid_window_seconds:10,raid_young_age_days:3,
    raid_join_threshold:3,raid_young_threshold:2,raid_duration_seconds:300};
  const modes=[];
  const monitor=createRaidMonitor({now:()=>now,log:()=>{},activate:async(guild,options)=>{
    modes.push(options.observe?'observe':'enforce');return {kind:options.observe?'observed':'active',expiresAt:now+300_000};
  }});
  const member={id:'one',guild:{id:'guild'},joinedTimestamp:now,user:{createdTimestamp:now-86_400_000}};
  for(const id of ['one','two','three']) await monitor.onMemberRaidSignal({...member,id},config);
  config.raid_mode='enforce';await monitor.onMemberRaidSignal({...member,id:'four'},config);
  assert.deepEqual(modes,['observe','enforce']);
});
