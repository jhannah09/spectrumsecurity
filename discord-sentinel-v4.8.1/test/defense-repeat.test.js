import test from 'node:test';
import assert from 'node:assert/strict';
import {claimRepeatAttack} from '../src/defense-repeat.js';
import {evaluateDefense,validatePolicy} from '../src/core/defense-policy.js';

const guild='123456789012345678',actor='223456789012345678',other='323456789012345678';
const incidentId='11111111-1111-4111-8111-111111111111';
const actionId='22222222-2222-4222-8222-222222222222';
const now=1_800_000_000_000,appliedAt=now-1000;
const signal=(id,occurredAt,extra={})=>({id,guildId:guild,actorId:actor,targetId:`channel-${id}`,
  kind:'channel_delete',occurredAt,details:{source:'audit'},...extra});

function fixture() {
  const evidence=[signal('old',appliedAt-100),signal('fresh:1',now-500),signal('fresh:2',now)];
  const event=evidence.at(-1),config={hold:true,policy:validatePolicy({mode:'enforce'})};
  const incident={id:incidentId,guild_id:guild,actor_id:actor,scope_key:`nuke.actor-burst:${actor}`,
    rule_id:'nuke.actor-burst',mode:'enforce',status:'open',created_ms:now-10_000,evidence:'Immutable prior evidence'};
  const finding=evaluateDefense(evidence,event,config.policy,now).find(item=>item.ruleId==='nuke.actor-burst');
  const state={action:{id:actionId,incident_id:incidentId,guild_id:guild,actor_id:actor,
    status:'applied',created_ms:now-2000,updated_ms:appliedAt},calls:[]};
  const db={execute:async(sql,args)=>{
    state.calls.push({sql,args});
    assert.match(sql,/^SELECT id,incident_id,guild_id,actor_id,status,created_ms,updated_ms/);
    assert.deepEqual(args,[guild,incidentId]);return [[state.action].filter(Boolean)];
  }};
  const options={event,finding,incident,config,evidence,evaluatedAt:now};
  return {state,db,options,run:()=>claimRepeatAttack(db,options)};
}

test('a separately qualifying attack after an applied ban prepares an immutable successor',async()=>{
  const f=fixture(),before=structuredClone(f.options),priorAction=structuredClone(f.state.action);
  const result=await f.run();
  assert.equal(result.scope,`nuke.actor-burst:${actor}:after:${actionId}`);
  assert.equal(result.previousIncidentId,incidentId);assert.equal(result.previousActionId,actionId);
  assert.equal(result.previousAppliedAt,appliedAt);assert.equal(result.finding.score,10);
  assert.equal(result.finding.actorId,actor);assert.equal(result.finding.ruleId,'nuke.actor-burst');
  assert.deepEqual(result.eventIds,['fresh:2','fresh:1']);
  assert.deepEqual(result.evidence.map(item=>item.id),result.eventIds);
  assert.deepEqual(f.options,before);assert.deepEqual(f.state.action,priorAction);
  assert.equal(f.state.calls.length,1);assert.ok(f.state.calls.every(call=>call.sql.startsWith('SELECT ')));
});

test('one post-ban deletion cannot borrow the previous attack score',async()=>{
  const f=fixture();f.options.evidence=f.options.evidence.filter(item=>item.id!=='fresh:1');
  assert.equal(await f.run(),null);assert.equal(f.state.calls.length,1);
});

test('an event exactly at the applied timestamp cannot begin or contribute to another attack',async()=>{
  const f=fixture();f.options.event={...f.options.event,occurredAt:appliedAt};
  assert.equal(await f.run(),null);
  const g=fixture();g.options.evidence=g.options.evidence.map(item=>item.id==='fresh:1'?{...item,occurredAt:appliedAt}:item);
  assert.equal(await g.run(),null);
});

test('a newly received old audit event cannot trigger a successor even with newer qualifying evidence',async()=>{
  const f=fixture();f.options.event=f.options.evidence[0];assert.equal(await f.run(),null);
});

test('only a matching confirmed applied ban permits a successor; ambiguous journals remain barriers',async()=>{
  for(const status of ['planned','running','review','unknown','APPLIED',null,undefined]) {
    const f=fixture();f.state.action.status=status;assert.equal(await f.run(),null);
  }
  const f=fixture();f.state.action=null;assert.equal(await f.run(),null);
  for(const mutate of [
    f=>{f.state.action.guild_id=other;},f=>{f.state.action.actor_id=other;},
    f=>{f.state.action.incident_id=actionId;},f=>{f.state.action.id='invalid-action';}
  ]) {
    const g=fixture();mutate(g);assert.equal(await g.run(),null);
  }
});

test('the prior incident and current policy must still identify the same enforced actor rule',async()=>{
  for(const mutate of [
    f=>{f.options.incident.guild_id=other;},f=>{f.options.incident.actor_id=other;},
    f=>{f.options.incident.rule_id='nuke.guild-burst';},f=>{f.options.incident.status='invalid';},
    f=>{f.options.incident.mode='observe';},f=>{f.options.config.policy.mode='observe';},
    f=>{f.options.finding.ruleId='raid.join-cohort';},f=>{f.options.finding.kind='raid';},
    f=>{f.options.finding.actorId=other;},f=>{f.options.event.actorId=null;},
    f=>{f.options.event.actorId='invalid';},f=>{f.options.event.guildId='invalid';},
    f=>{f.options.incident.scope_key=`nuke.actor-burst:${other}`;},
    f=>{f.options.incident.scope_key=`nuke.actor-burst:${actor}:after:invalid`;},
    f=>{f.options.incident.id='invalid';},f=>{f.options.incident.created_ms='invalid';}
  ]) {
    const f=fixture();mutate(f);assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
});

test('a successor can follow another valid successor without reopening an earlier action',async()=>{
  const f=fixture();f.options.incident.scope_key=`nuke.actor-burst:${actor}:after:33333333-3333-4333-8333-333333333333`;
  assert.equal((await f.run()).scope,`nuke.actor-burst:${actor}:after:${actionId}`);
});

test('a new incident does not require the previous verification hold or ban flags to remain enabled',async()=>{
  const f=fixture();f.options.config.hold=false;f.options.config.policy.banAttackingBots=false;
  f.options.config.policy.banUserAttackers=false;
  assert.equal((await f.run()).finding.score,10);
});

test('current policy and independently recomputed evidence determine the new score',async()=>{
  const f=fixture();f.options.finding.score=999;f.options.finding.reasons=['Caller supplied'];
  const result=await f.run();assert.equal(result.finding.score,10);assert.ok(!result.finding.reasons.includes('Caller supplied'));
  const g=fixture();g.options.config.policy.nukeScore=15;assert.equal(await g.run(),null);
});

test('repeated IDs, old, future, unsupported and unrelated evidence never contribute to the successor',async()=>{
  const f=fixture();f.options.evidence.push(
    ...Array(4).fill(f.options.evidence[0]),...Array(4).fill(f.options.evidence[1]),
    signal('other-actor',now,{actorId:other}),signal('other-guild',now,{guildId:other}),
    signal('same-time',appliedAt),signal('future',now+1),signal('stale',now-60_001),
    signal('unsupported',now,{kind:'made-up-action'}),signal('bad-details',now,{details:null}),
    signal('join',now,{kind:'member_join'}));
  const result=await f.run();assert.equal(result.finding.score,10);
  assert.deepEqual(result.eventIds,['fresh:2','fresh:1']);
});

test('the trigger is authoritative when evidence repeats its ID with conflicting timestamps or actors',async()=>{
  const f=fixture();f.options.evidence=[
    {...f.options.event,occurredAt:appliedAt-1},
    {...f.options.event,actorId:other},f.options.evidence[1]];
  const result=await f.run();assert.equal(result.finding.score,10);assert.deepEqual(result.eventIds,['fresh:2','fresh:1']);
});

test('malformed or temporally impossible prior ban timestamps fail closed',async()=>{
  for(const value of [null,undefined,NaN,Infinity,0,-1,'','invalid','1.5',' 1','1e12',false,Number.MAX_SAFE_INTEGER+1]) {
    const f=fixture();f.state.action.updated_ms=value;assert.equal(await f.run(),null);
    const g=fixture();g.state.action.created_ms=value;assert.equal(await g.run(),null);
  }
  const f=fixture();f.state.action.updated_ms=now+1;assert.equal(await f.run(),null);
  const g=fixture();g.state.action.created_ms=now;assert.equal(await g.run(),null);
  const h=fixture();h.state.action.created_ms=String(h.state.action.created_ms);h.state.action.updated_ms=String(appliedAt);
  assert.equal((await h.run()).previousAppliedAt,appliedAt);
});

test('malformed, stale, future or over-budget inputs cannot query or reuse a prior action',async()=>{
  for(const mutate of [
    f=>{f.options.event={...f.options.event,details:null};},
    f=>{f.options.event={...f.options.event,occurredAt:now+1};},
    f=>{f.options.event={...f.options.event,occurredAt:now-60_001};},
    f=>{f.options.evaluatedAt=NaN;},f=>{f.options.evidence=Array(5001).fill(f.options.event);},
    f=>{f.options.config.policy.banAttackingBots='true';},f=>{f.options.evidence=null;}
  ]) {
    const f=fixture();mutate(f);assert.equal(await f.run(),null);assert.equal(f.state.calls.length,0);
  }
});

test('report IDs are bounded while the complete qualifying post-ban score remains reproducible',async()=>{
  const f=fixture();f.options.evidence=Array.from({length:200},(_,index)=>signal(`fresh:${index}`,now));
  const result=await f.run();assert.equal(result.finding.score,1000);assert.equal(result.evidence.length,200);
  assert.equal(result.eventIds.length,100);assert.equal(new Set(result.eventIds).size,100);
  const replay=evaluateDefense(result.evidence,f.options.event,f.options.config.policy,now).find(item=>item.ruleId==='nuke.actor-burst');
  assert.deepEqual(replay,result.finding);
});

test('database failures propagate so the caller can roll back its transaction',async()=>{
  const f=fixture();f.db.execute=async()=>{throw new Error('Database unavailable');};
  await assert.rejects(f.run(),/Database unavailable/);
});


test('a resolved latest applied predecessor still permits a new independent attack window',async()=>{
  const f=fixture();f.options.incident.status='resolved';
  assert.equal((await f.run()).previousIncidentId,incidentId);
  assert.equal(f.options.incident.status,'resolved');
});
