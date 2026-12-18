import test from 'node:test';
import assert from 'node:assert/strict';
import {RollingCounter} from '../src/security/rolling-counter.js';
import {shouldTriggerRaid,isActiveRaid,parseIncidentExpiry,shouldUnpauseOwnedInvite,limitLockdownSeconds} from '../src/security/raid-policy.js';
import {eligibleForSpamEnforcement,spamThresholdReached} from '../src/security/spam-policy.js';
import {redactSecrets} from '../src/core/secrets.js';
import {JoinCohort} from '../src/security/join-cohort.js';

test('rolling counter counts only ticks within window and resets old buckets',()=>{
  const window=new RollingCounter({seconds:10,maxKeys:4,idleMs:10_000});
  assert.equal(window.count('g',3,100_000).count,1);
  assert.equal(window.count('g',3,101_100).count,2);
  assert.equal(window.count('g',3,102_500).count,3);
  assert.equal(window.count('g',3,104_000).count,2);
  assert.equal(window.count('g',3,120_000).count,1);
});
test('rolling counter memory capped under unique users',()=>{
  const win=new RollingCounter({seconds:3,maxKeys:1,idleMs:1000});
  assert.equal(win.count('a',1,1000).capacityExceeded,false);
  assert.equal(win.count('b',1,1100).capacityExceeded,true);
  assert.equal(win.count('b',1,3000).capacityExceeded,false);
});
test('raid requires both a distinct join burst and enough young accounts',()=>{
  assert.equal(shouldTriggerRaid({joins:9,youngJoins:5}),false);
  assert.equal(shouldTriggerRaid({joins:10,youngJoins:0}),false);
  assert.equal(shouldTriggerRaid({joins:10,youngJoins:5}),true);
  assert.equal(shouldTriggerRaid({joins:9,youngJoins:4}),false);
});
test('raid state expires and invite pause ownership is conservative',()=>{
  const now=Date.now();
  assert.equal(isActiveRaid({status:'degraded',expires_ms:String(now+10_000)},now),true);
  assert.equal(isActiveRaid({status:'active',expires_ms:String(now-10)},now),false);
  assert.equal(isActiveRaid({status:'ended',expires_ms:String(now+10_000)},now),false);
  assert.equal(isActiveRaid({status:'observed',expires_ms:String(now+10_000)},now),false);
  assert.equal(isActiveRaid({status:'planned',expires_ms:String(now+10_000)},now),true);
  assert.equal(isActiveRaid({status:'unknown',expires_ms:String(now+10_000)},now),false);
  assert.equal(shouldUnpauseOwnedInvite({owned:true,expectedUntil:now+100_000,actualUntil:now+100_500,now}),false);
  assert.equal(shouldUnpauseOwnedInvite({owned:true,expectedUntil:now+100_000,actualUntil:now+100_000,now}),true);
  assert.equal(shouldUnpauseOwnedInvite({owned:false,expectedUntil:now+100_000,actualUntil:now+100_000,now}),false);
  assert.equal(shouldUnpauseOwnedInvite({owned:true,expectedUntil:now+100_000,actualUntil:now+130_000,now}),false);
  assert.equal(parseIncidentExpiry(null),null);
  assert.equal(limitLockdownSeconds(7200),3600);
});
test('spam threshold and staff exemptions',()=>{
  assert.equal(spamThresholdReached({count:12,threshold:12}),true);
  assert.equal(spamThresholdReached({count:11,threshold:12}),false);
  assert.equal(eligibleForSpamEnforcement({id:'1',user:{bot:false},guild:{ownerId:'2'},permissions:{has:()=>false}},'3'),true);
  assert.equal(eligibleForSpamEnforcement({id:'2',user:{bot:false},guild:{ownerId:'2'},permissions:{has:()=>false}},'3'),false);
  assert.equal(eligibleForSpamEnforcement({id:'1',user:{bot:false},guild:{ownerId:'2'},permissions:{has:p=>p==='ManageGuild'}},'3'),false);
});
test('secret text is redacted even from nested error messages',()=>{
  process.env.DISCORD_TOKEN='verysecret-token-test-value';
  assert.equal(redactSecrets('failed verysecret-token-test-value'), 'failed [REDACTED]');
  delete process.env.DISCORD_TOKEN;
});
test('cohort ignores duplicate deliveries and repeated joins by one member within a window',()=>{
  const now=1_800_000_000_000;
  const cohort=new JoinCohort();
  const member={id:'one',guild:{id:'guild'},joinedTimestamp:now,user:{createdTimestamp:now-86_400_000}};
  assert.equal(cohort.record(member,10,3,now).joins,1);
  assert.equal(cohort.record(member,10,3,now+100).duplicate,true);
  assert.equal(cohort.record({...member,joinedTimestamp:now+200},10,3,now+200).joins,1);
  assert.equal(cohort.record({...member,id:'two'},10,3,now+200).joins,2);
  assert.equal(cohort.snapshot('guild',10,now+200,3).youngJoins,2);
  assert.equal(cohort.record({...member,joinedTimestamp:now+11_000},10,3,now+11_000).joins,1);
});
test('cohort resource limits are explicit and old identities are pruned',()=>{
  const now=1_800_000_000_000;
  const cohort=new JoinCohort({maxGuilds:1,maxMembers:1,maxPerGuild:1});
  const member={id:'one',guild:{id:'guild'},joinedTimestamp:now,user:{createdTimestamp:now-86_400_000}};
  assert.equal(cohort.record(member,10,3,now).capacityExceeded,false);
  assert.equal(cohort.record({...member,id:'two'},10,3,now).capacityExceeded,true);
  assert.equal(cohort.record({...member,id:'two',joinedTimestamp:now+61_000},10,3,now+61_000).capacityExceeded,false);
  assert.equal(cohort.members,1);
  assert.equal(cohort.record({...member,joinedTimestamp:NaN},10,3,now).invalid,true);
});
