import test from 'node:test';
import assert from 'node:assert/strict';
import {queueJoinAlert} from '../src/alerts/dispatcher.js';
const now=1_800_000_000_000;
test('joins log without gate configuration and repeated Gateway delivery counts one membership',async()=>{
  const guild={id:'811456789012345678'},sent=[],timers=[];
  const member={id:'821456789012345678',guild,joinedTimestamp:now,user:{createdTimestamp:now-86400_000}};
  const services={now:()=>now,listAlertRoutes:async()=>[{category:'join',channel_id:'831456789012345678'}],
    setTimeout:fn=>{timers.push(fn);return {unref(){}};},sendSecurityAlert:async(g,c,text)=>{sent.push({g,c,text});}};
  await Promise.all([queueJoinAlert(member,{},services),queueJoinAlert(member,{},services)]);
  assert.equal(timers.length,1);timers[0]();assert.equal(sent.length,1);assert.equal(sent[0].c,'join');
  assert.match(sent[0].text,/1 member\(s\)/);assert.doesNotMatch(sent[0].text,/assigned Unverified/);
  await queueJoinAlert({...member,joinedTimestamp:now+1},{},{...services,now:()=>now+1});
  assert.equal(timers.length,2);timers[1]();assert.equal(sent.length,2);
});
