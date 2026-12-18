import test from 'node:test';
import assert from 'node:assert/strict';
import {claimBanRecheck,BAN_RECHECK_LIMITS} from '../src/defense-recheck.js';
import {evaluateDefense,validatePolicy} from '../src/core/defense-policy.js';

const guild='123456789012345678',actor='223456789012345678',other='323456789012345678';
const id='11111111-1111-4111-8111-111111111111',now=1_800_000_000_000;
const copy=value=>structuredClone(value);
function fixture() {
  const evidence=Array.from({length:4},(_,index)=>({id:`audit:${index}`,guildId:guild,actorId:actor,
    targetId:`channel-${index}`,kind:'channel_create',occurredAt:now-3000+index*1000,details:{source:'audit'}}));
  const event=evidence.at(-1),config={hold:true,policy:validatePolicy({mode:'enforce'})};
  const incident={id,guild_id:guild,actor_id:actor,scope_key:`nuke.actor-burst:${actor}`,rule_id:'nuke.actor-burst',
    mode:'enforce',status:'open',created_ms:now-10_000,evidence:'Original immutable evidence'};
  const finding=evaluateDefense(evidence,event,config.policy,now).find(row=>row.ruleId==='nuke.actor-burst');
  const state={action:null,previousAction:null,budget:{guild_count:0,incident_count:0,incident_cooldown:0},failInsert:false,insertAffected:1,calls:[],claims:[]};
  const db={execute:async(sql,args)=>{
    state.calls.push({sql,args});
    if(sql.includes('SELECT id FROM defense_bot_actions')) {
      assert.deepEqual(args,[guild,id]);return [[state.action].filter(Boolean)];
    }
    if(sql.includes('SELECT id,incident_id,guild_id,actor_id,status,created_ms,updated_ms')) {
      assert.deepEqual(args,[guild,'33333333-3333-4333-8333-333333333333','22222222-2222-4222-8222-222222222222']);
      return [[state.previousAction].filter(Boolean)];
    }
    if(sql.includes('AS guild_count')) {
      assert.deepEqual(args,[actor,id,actor,id,guild]);return [[state.budget]];
    }
    if(sql.startsWith('INSERT INTO security_events')) {
      if(state.failInsert)throw new Error('Recheck claim could not be committed');
      assert.deepEqual(args.slice(0,2),[guild,actor]);state.claims.push(JSON.parse(args[2]));return [{affectedRows:state.insertAffected}];
    }
    throw new Error(`Unexpected query: ${sql}`);
  }};
  const options={event,finding,incident,config,evidence,evaluatedAt:now};
  return {state,db,options,run:()=>claimBanRecheck(db,options)};
}

function successorFixture() {
  const f=fixture(),previousIncidentId='33333333-3333-4333-8333-333333333333';
  const previousActionId='22222222-2222-4222-8222-222222222222',previousAppliedAt=now-3000;
  f.options.incident.scope_key=`nuke.actor-burst:${actor}:after:${previousActionId}`;
  f.options.incident.created_ms=now-2000;
  f.options.incident.evidence=JSON.stringify({previousIncidentId,previousActionId,previousAppliedAt});
  const event=f.options.event;
  f.options.evidence=[{...event,id:'prior-attack',occurredAt:now-4000},
    {...event,id:'new-attack:1',kind:'channel_delete',occurredAt:now-1500},
    {...event,id:'new-attack:2',kind:'role_delete',occurredAt:now}];
  f.options.event=f.options.evidence.at(-1);
  f.options.finding=evaluateDefense(f.options.evidence,f.options.event,f.options.config.policy,now)
    .find(row=>row.ruleId==='nuke.actor-burst');
  f.state.previousAction={id:previousActionId,incident_id:previousIncidentId,guild_id:guild,actor_id:actor,
    status:'applied',created_ms:now-5000,updated_ms:previousAppliedAt};
  return f;
}

test('fresh qualifying actor evidence claims ban-only work without changing the existing incident',async()=>{
  const f=fixture(),original=copy(f.options.incident),result=await f.run();
  assert.equal(result.id,id);assert.equal(result.responseRecheck,true);assert.equal(result.triggerEventId,f.options.event.id);
  assert.equal(result.mode,'enforce');assert.equal(result.score,12);assert.equal(result.actorId,actor);
  assert.equal(result.createdAt,now-10_000);assert.deepEqual(result.recheck,BAN_RECHECK_LIMITS);
  assert.deepEqual(f.options.incident,original);assert.equal(f.state.claims.length,1);
  assert.deepEqual(f.state.claims[0],{incidentId:id,triggerEventId:f.options.event.id,score:12,
    reasons:result.reasons,eventIds:['audit:3','audit:0','audit:1','audit:2']});
  assert.equal(f.state.calls.length,3);assert.ok(f.state.calls.every(call=>!/^UPDATE|^DELETE/.test(call.sql)));
});

test('the current engine result controls claim score and reasons rather than caller-supplied descriptions',async()=>{
  const f=fixture();f.options.finding.score=999;f.options.finding.reasons=['Forged evidence'];
  const result=await f.run();assert.equal(result.score,12);assert.ok(!result.reasons.includes('Forged evidence'));
});

test('cohort, observe, missing holds or disabled ban policies cannot request a recheck',async()=>{
  for(const mutate of [
    f=>{f.options.finding.ruleId='nuke.guild-burst';},f=>{f.options.finding.actorId=null;},
    f=>{f.options.config.policy.mode='observe';},f=>{f.options.config.hold=false;},
    f=>{f.options.config.hold=1;},f=>{f.options.config.policy.banAttackingBots=false;f.options.config.policy.banUserAttackers=false;},
    f=>{f.options.incident.mode='observe';},f=>{f.options.incident.status='resolved';}
  ]) {
    const f=fixture();mutate(f);assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
});

test('another guild, actor or scope cannot borrow an existing incident',async()=>{
  for(const mutate of [
    f=>{f.options.incident.guild_id=other;},f=>{f.options.incident.actor_id=other;},
    f=>{f.options.incident.scope_key=`nuke.actor-burst:${other}`;},f=>{f.options.finding.actorId=other;},
    f=>{f.options.event.actorId=null;},f=>{f.options.incident.rule_id='nuke.guild-burst';},
    f=>{f.options.incident.id='not-a-uuid';},f=>{f.options.incident.created_ms='not-a-clock';}
  ]) {
    const f=fixture();mutate(f);assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
});

test('stale, future or below-threshold current evidence cannot rearm an old incident',async()=>{
  for(const mutate of [
    f=>{f.options.event={...f.options.event,occurredAt:now-60_001};},
    f=>{f.options.event={...f.options.event,occurredAt:now+1};},
    f=>{f.options.evidence=[];},f=>{f.options.config.policy.nukeScore=100;},
    f=>{f.options.evidence=f.options.evidence.map(row=>({...row,actorId:other}));}
  ]) {
    const f=fixture();mutate(f);assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
});

test('every existing ban journal status is a barrier, including planned and unknown states',async()=>{
  for(const status of ['planned','running','review','applied','unknown']) {
    const f=fixture();f.state.action={id:'an-existing-action',status};
    assert.equal(await f.run(),null);assert.equal(f.state.calls.length,1);assert.equal(f.state.claims.length,0);
  }
});

test('five-second cooldown and rolling per-incident and per-guild budgets block extra work',async()=>{
  for(const budget of [
    {guild_count:1,incident_count:1,incident_cooldown:1},
    {guild_count:3,incident_count:3,incident_cooldown:0},
    {guild_count:12,incident_count:0,incident_cooldown:0}
  ]) {
    const f=fixture();f.state.budget=budget;assert.equal(await f.run(),null);assert.equal(f.state.claims.length,0);
  }
  const f=fixture();f.state.budget={guild_count:'11',incident_count:'2',incident_cooldown:'0'};
  assert.equal((await f.run()).responseRecheck,true);
});

test('malformed budget responses fail closed rather than treating missing counts as zero',async()=>{
  for(const value of [null,undefined,-1,NaN,Infinity,'','bad','1.5',false]) {
    const f=fixture();f.state.budget.guild_count=value;
    assert.equal(await f.run(),null);assert.equal(f.state.claims.length,0);
  }
});

test('cooldown and claim timestamps come from the database clock with millisecond precision',async()=>{
  const f=fixture();await f.run();
  const budget=f.state.calls[1],insert=f.state.calls[2];
  assert.match(budget.sql,/created_at>=NOW\(\)-INTERVAL 61 SECOND/);
  assert.match(budget.sql,/UNIX_TIMESTAMP\(NOW\(3\)\)\*1000/);
  assert.match(budget.sql,/claimedAtMs/);assert.match(budget.sql,/clock_ms-5000/);assert.match(budget.sql,/clock_ms-60000/);
  assert.ok(insert.sql.includes("JSON_SET(?,'$.claimedAtMs',CAST(UNIX_TIMESTAMP(NOW(3))*1000 AS UNSIGNED))"));
  assert.ok(!budget.args.includes(now));assert.ok(!JSON.stringify(f.state.claims[0]).includes(String(now)));
});

test('claim insertion failure propagates so recordSignal can roll back before any response work',async()=>{
  const f=fixture();f.state.failInsert=true;
  await assert.rejects(f.run(),/could not be committed/);assert.equal(f.state.claims.length,0);
});
test('an unconfirmed claim insertion cannot return response work',async()=>{
  const f=fixture();f.state.insertAffected=0;await assert.rejects(f.run(),/could not be confirmed/);
});

test('claim evidence is bounded, distinct, actor-only and confined to the current window',async()=>{
  const f=fixture();f.options.evidence=[
    ...Array.from({length:140},(_,index)=>({...f.options.event,id:`own:${index}`})),
    {...f.options.event,id:'other-actor',actorId:other},{...f.options.event,id:'other-guild',guildId:other},
    {...f.options.event,id:'stale',occurredAt:now-60_001},
    {...f.options.event,id:'unknown',kind:'not-a-threat'}
  ];
  const result=await f.run();assert.equal(result.eventIds.length,100);assert.equal(new Set(result.eventIds).size,100);
  assert.equal(result.eventIds[0],f.options.event.id);
  for(const id of ['other-actor','other-guild','stale','unknown'])assert.ok(!result.eventIds.includes(id));
});

test('input event and evidence budgets reject malformed records without database work',async()=>{
  for(const mutate of [f=>{f.options.evidence=Array(5001).fill(f.options.event);},
    f=>{f.options.event={...f.options.event,details:null};},f=>{f.options.evaluatedAt=NaN;},
    f=>{f.options.config.policy.banUserAttackers='true';}]) {
    const f=fixture();mutate(f);assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
});

test('a hierarchy-refused successor rechecks only its independently qualifying post-ban window',async()=>{
  const f=successorFixture(),before=copy(f.options.incident),prior=copy(f.state.previousAction);
  const result=await f.run();
  assert.equal(result.id,id);assert.equal(result.responseRecheck,true);assert.equal(result.score,10);
  assert.equal(result.previousIncidentId,f.state.previousAction.incident_id);
  assert.equal(result.previousActionId,f.state.previousAction.id);assert.equal(result.previousAppliedAt,now-3000);
  assert.deepEqual(result.eventIds,['new-attack:2','new-attack:1']);
  assert.deepEqual(f.state.claims[0].eventIds,result.eventIds);assert.equal(f.state.calls.length,4);
  assert.deepEqual(f.options.incident,before);assert.deepEqual(f.state.previousAction,prior);
  assert.ok(f.state.calls.every(call=>!/^UPDATE|^DELETE/.test(call.sql)));
});

test('a successor cannot borrow old evidence or use a newly delivered pre-ban trigger',async()=>{
  const f=successorFixture();f.options.evidence=f.options.evidence.filter(row=>row.id!=='new-attack:1');
  f.options.evidence.push(...Array.from({length:4},(_,index)=>({...f.options.evidence[0],id:`prior:${index}`})));
  assert.equal(await f.run(),null);assert.equal(f.state.claims.length,0);
  const g=successorFixture();g.options.event={...g.options.event,occurredAt:now-3000};
  assert.equal(await g.run(),null);assert.equal(g.state.claims.length,0);
});

test('successor lineage metadata must match its exact scope and immutable prior ban',async()=>{
  for(const mutate of [
    details=>{details.previousIncidentId=id;},details=>{details.previousIncidentId='invalid';},
    details=>{details.previousActionId='44444444-4444-4444-8444-444444444444';},
    details=>{details.previousAppliedAt='1800000000000';},details=>{details.previousAppliedAt=0;}
  ]) {
    const f=successorFixture(),details=JSON.parse(f.options.incident.evidence);mutate(details);
    f.options.incident.evidence=JSON.stringify(details);assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
  for(const evidence of ['invalid JSON',null,[],{}]) {
    const f=successorFixture();f.options.incident.evidence=evidence;
    assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
  const f=successorFixture();f.options.incident.evidence=JSON.parse(f.options.incident.evidence);
  assert.equal((await f.run()).score,10);
});

test('ambiguous, mismatched or changed prior bans never authorize successor rechecks',async()=>{
  for(const mutate of [
    f=>{f.state.previousAction=null;},f=>{f.state.previousAction.status='planned';},
    f=>{f.state.previousAction.status='running';},f=>{f.state.previousAction.status='review';},
    f=>{f.state.previousAction.status='unknown';},f=>{f.state.previousAction.guild_id=other;},
    f=>{f.state.previousAction.actor_id=other;},f=>{f.state.previousAction.incident_id=id;},
    f=>{f.state.previousAction.id=id;},f=>{f.state.previousAction.updated_ms+=1;},
    f=>{f.state.previousAction.created_ms=now;},f=>{f.state.previousAction.created_ms=null;},
    f=>{f.options.incident.created_ms=now-3000;}
  ]) {
    const f=successorFixture();mutate(f);assert.equal(await f.run(),null);assert.equal(f.state.claims.length,0);
  }
});

test('a successor with any own ban row stays blocked without rereading or touching its predecessor',async()=>{
  for(const status of ['planned','running','review','applied','unknown']) {
    const f=successorFixture();f.state.action={id:'own-ambiguous-action',status};
    assert.equal(await f.run(),null);assert.equal(f.state.calls.length,1);assert.equal(f.state.claims.length,0);
  }
});
