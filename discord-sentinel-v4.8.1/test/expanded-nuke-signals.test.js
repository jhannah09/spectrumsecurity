import test from 'node:test';
import assert from 'node:assert/strict';
import {evaluateDefense} from '../src/core/defense-policy.js';
const now=1_800_000_000_000;
function events(kinds,actorId='attacker') {
  return kinds.map((kind,index)=>({id:`signal-${index}`,guildId:'guild',actorId,targetId:`target-${index}`,kind,
    occurredAt:now,details:{}}));
}
test('rapid deletion, creation, bans and kicks meet the documented default actor thresholds',()=>{
  for(const [kind,count,score] of [['channel_delete',2,10],['channel_create',4,12],['member_ban',4,12],['member_kick',5,10]]) {
    const input=events(Array(count).fill(kind));
    const matched=evaluateDefense(input,input.at(-1)).find(row=>row.ruleId==='nuke.actor-burst');
    assert.equal(matched?.score,score,kind);assert.equal(matched.actorId,'attacker');
    const fewer=input.slice(0,-1);
    assert.ok(!evaluateDefense(fewer,fewer.at(-1)).some(row=>row.ruleId==='nuke.actor-burst'),kind);
  }
});
test('disjoint message-rate signals combine with other attributed nuke evidence',()=>{
  for(const kinds of [['bot_message_spam','bot_message_spam'],['channel_delete','bot_message_spam']]) {
    const input=events(kinds);
    assert.ok(evaluateDefense(input,input.at(-1)).some(row=>row.ruleId==='nuke.actor-burst'));
  }
  const input=events(['bot_message_spam','bot_message_spam']);input[0].actorId='another-account';
  assert.ok(!evaluateDefense(input,input.at(-1)).some(row=>row.ruleId==='nuke.actor-burst'));
  input[0].actorId='attacker';input[0].id=input[1].id;
  assert.ok(!evaluateDefense(input,input.at(-1)).some(row=>row.ruleId==='nuke.actor-burst'));
});
