import test from 'node:test';
import assert from 'node:assert/strict';
import {evaluateSpamScore,SPAM_SCORE_LIMITS} from '../src/security/spam-score.js';

const now=1_800_000_000_000,membership=now-86400_000;
const id=(at,serial)=>(((BigInt(at)-1420070400000n)<<22n)|BigInt(serial)).toString();
const policy={threshold:5,windowSeconds:8,scoreThreshold:100,scoreWindowSeconds:60};
const burst=(at,serial=0,count=5)=>({messageIds:Array.from({length:count},(_,index)=>id(at-count+index+1,serial+index))});
const evaluate=(bursts,settings=policy,at=now,joined=membership)=>evaluateSpamScore(bursts,settings,at,joined);

test('two distinct fresh bursts exceed default score while one burst cannot ban',()=>{
  const first=burst(now,1),second=burst(now,100);
  const one=evaluate([first]);assert.equal(one.score,60);assert.equal(one.qualifies,false);assert.equal(one.count,5);
  const two=evaluate([first,second]);assert.equal(two.score,120);assert.equal(two.qualifies,true);assert.equal(two.count,10);
  assert.equal(new Set(two.messageIds).size,10);assert.match(two.reasons.join('\n'),/120\/100/);
  assert.equal(SPAM_SCORE_LIMITS.defaultThreshold,100);
});

test('score decays with actual Discord message time and expires without a new burst',()=>{
  const evidence=[burst(now,1),burst(now,100)];
  assert.equal(evaluate(evidence,policy,now+1).score,120,'millisecond transport delays do not immediately consume one point');
  assert.equal(evaluate(evidence,policy,now+20_000).score,80);
  assert.equal(evaluate(evidence,policy,now+30_000).score,60);
  assert.equal(evaluate(evidence,policy,now+60_000).score,0);
  assert.deepEqual(evaluate(evidence,policy,now+60_000).messageIds,[]);
});

test('expired partial cohorts cannot retain the full original burst score',()=>{
  const aged={messageIds:[id(now-60_000,1),id(now-59_000,2),id(now-58_000,3),id(now-57_000,4),id(now-56_000,5)]};
  const result=evaluate([aged,burst(now,100)]);assert.equal(result.score,60);assert.equal(result.count,5);assert.equal(result.bursts.length,1);
});

test('message counts and timestamps are derived from evidence rather than extra supplied score fields',()=>{
  const source=burst(now,1);source.score=999;source.timestamp=now+9999;
  assert.equal(evaluate([source]).score,60);
  const reversed={messageIds:[...source.messageIds].reverse()},result=evaluate([reversed]);
  assert.deepEqual(result.messageIds,source.messageIds);assert.deepEqual(reversed.messageIds,[...source.messageIds].reverse());
});

test('overlapping cohorts, repeated IDs and incomplete cohorts are rejected',()=>{
  const first=burst(now,1);
  assert.throws(()=>evaluate([first,first]),/distinct/);
  assert.throws(()=>evaluate([{messageIds:[...first.messageIds.slice(0,4),first.messageIds[0]]}]),/distinct/);
  assert.throws(()=>evaluate([burst(now,1,4)]),/complete/);
  assert.throws(()=>evaluate([{messageIds:[]}]),/complete/);
});

test('future, previous-membership and invalid snowflake evidence is rejected',()=>{
  assert.throws(()=>evaluate([burst(now+1,1)]),/future/);
  assert.throws(()=>evaluate([burst(now,1)],policy,now,now-2),/older membership/);
  for(const value of ['message-1','0000000000000001','9999999999999999999999',123,null]) {
    const source=burst(now,1);source.messageIds[0]=value;
    assert.throws(()=>evaluate([source]),/Discord|ID/);
  }
});

test('slow messages cannot be relabeled as a qualifying rate burst',()=>{
  const source=burst(now,1);source.messageIds[0]=id(now-8001,999);
  assert.throws(()=>evaluate([source]),/rate window/);
});

test('current owner threshold and window determine eligibility',()=>{
  assert.equal(evaluate([burst(now,1)],{...policy,scoreThreshold:60}).qualifies,true);
  assert.equal(evaluate([burst(now,1),burst(now,100)],{...policy,scoreThreshold:180}).qualifies,false);
  assert.throws(()=>evaluate([burst(now,1)],{...policy,threshold:6}),/complete/);
  const source=burst(now,1);source.messageIds[0]=id(now-5000,999);
  assert.throws(()=>evaluate([source],{...policy,windowSeconds:3}),/rate window/);
});

test('score and evidence budgets are bounded',()=>{
  const bursts=Array.from({length:10},(_,index)=>burst(now,index*100+1,100));
  const result=evaluate(bursts,{...policy,threshold:100,scoreThreshold:600});
  assert.equal(result.score,600);assert.equal(result.count,1000);assert.equal(result.qualifies,true);
  assert.throws(()=>evaluate([...bursts,burst(now,2000)]),/budget/);
  assert.throws(()=>evaluate([burst(now,1,101)]),/complete/);
});

test('malformed policy, clocks and membership are rejected before a score is returned',()=>{
  for(const changed of [{threshold:4},{threshold:101},{windowSeconds:2},{windowSeconds:61},
    {scoreThreshold:59},{scoreThreshold:601},{scoreThreshold:'100'},{scoreWindowSeconds:9},{scoreWindowSeconds:121}])
    assert.throws(()=>evaluate([],{...policy,...changed}),/Invalid/);
  for(const at of [NaN,0,-1,Infinity,'1800000000000'])assert.throws(()=>evaluate([],policy,at),/Invalid/);
  assert.throws(()=>evaluate([],policy,now,now+1),/Invalid/);
});
