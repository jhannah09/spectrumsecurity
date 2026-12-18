import test from 'node:test';
import assert from 'node:assert/strict';
import {ACTORS,SCENARIOS,mismatches,replayScenario,runAll} from '../scripts/detection-bench.js';

test('every recorded attack and legitimate-activity scenario still behaves as documented',()=>{
  for(const {scenario,result} of runAll())
    assert.deepEqual(mismatches(scenario,result),[],`${scenario.id}: ${mismatches(scenario,result).join('; ')}`);
});

test('fast destructive attacks are named within five of the attacker’s actions',()=>{
  const fast=['wipe-channels-fast','wipe-roles-fast','mass-ban','mass-kick','channel-flood','prune-then-wipe','privilege-escalation','slow-wipe-30s'];
  for(const id of fast) {
    const scenario=SCENARIOS.find(item=>item.id===id);
    const finding=replayScenario(scenario).attackerFinding;
    assert.ok(finding&&finding.actorActions<=5,`${id} named after ${finding?.actorActions}`);
  }
});

test('coordinated attacks across several accounts raise guild evidence without naming anyone',()=>{
  const result=replayScenario(SCENARIOS.find(item=>item.id==='coordinated-6-accounts'));
  assert.equal(result.guildFinding.eventNumber,5);
  assert.equal(result.actorFindings.size,0);
});

test('ordinary administration stays below the default threshold, including server setup and emoji cleanup',()=>{
  for(const id of ['moderator-bans-3','emoji-cleanup-9','server-setup'])
    assert.equal(replayScenario(SCENARIOS.find(item=>item.id===id)).flagged,false,id);
});

test('known false positives and the documented evasion are pinned so a change must update the docs',()=>{
  assert.equal(replayScenario(SCENARIOS.find(item=>item.id==='evasion-61s')).flagged,false,'one action per 61 s outlasts the 60 s window');
  for(const id of ['ticket-bot-untrusted','moderator-kicks-5','restructure-admin']) {
    const scenario=SCENARIOS.find(item=>item.id===id);
    assert.ok(scenario.known,`${id} must carry its documented reason`);
    assert.equal(replayScenario(scenario).flagged,true,id);
  }
});

test('trusting the ticket bot removes the false positive without trusting anyone else',()=>{
  const trusted=SCENARIOS.find(item=>item.id==='ticket-bot-trusted');
  assert.equal(replayScenario(trusted).flagged,false);
  // The same list does not protect a different account performing the same actions.
  const other={...trusted,steps:trusted.steps.map(step=>({...step,actorId:ACTORS.attacker}))};
  assert.equal(replayScenario(other).flagged,true);
});

test('the harness can fail: wrong expectations are reported',()=>{
  const scenario=SCENARIOS.find(item=>item.id==='wipe-channels-fast');
  const result=replayScenario(scenario);
  assert.equal(mismatches({...scenario,expect:{actorActions:3}},result).length,1);
  assert.equal(mismatches({...scenario,expect:{undetected:true}},result).length,1);
  assert.equal(mismatches({...scenario,expect:{flagged:false}},result).length,1);
  assert.equal(mismatches({...scenario,expect:{guildEvent:2}},result).length>=1,true);
});
