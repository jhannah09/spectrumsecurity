import test from 'node:test';
import assert from 'node:assert/strict';
import {AuditLogEvent} from 'discord.js';
import {DEFAULT_POLICY,MAX_TRUSTED_ACTORS,evaluateDefense,isTrustedBelowThreshold,trustedThreshold,validatePolicy} from '../src/core/defense-policy.js';
import {normalizeAuditEntry} from '../src/discord/defense-adapter.js';
import {defenseCommand,planTrustChange} from '../src/discord/defense-commands.js';

const NOW=1_800_000_000_000;
const A='111111111111111111',B='222222222222222222',BOT='333333333333333333',OWNER='444444444444444444';
const ev=(id,kind,actorId,extra={})=>({id,guildId:'guild',actorId,targetId:`target-${id}`,kind,occurredAt:NOW,details:{},...extra});
const run=(kind,count,actorId,policy,extra={})=>{
  const input=Array.from({length:count},(_,i)=>ev(`${kind}-${actorId}-${i}`,kind,actorId,extra));
  return evaluateDefense(input,input.at(-1),policy);
};

test('trusted list defaults to empty and is normalized, bounded and validated rather than coerced',()=>{
  assert.deepEqual(DEFAULT_POLICY.trustedActorIds,[]);
  assert.equal(DEFAULT_POLICY.trustedNukeScore,100);
  assert.deepEqual(validatePolicy({trustedActorIds:[B,A,B]}).trustedActorIds,[A,B]);
  // A stored pre-4.5 policy has neither field and must keep loading.
  const legacy={...DEFAULT_POLICY};delete legacy.trustedActorIds;delete legacy.trustedNukeScore;
  assert.deepEqual(validatePolicy(legacy).trustedActorIds,[]);
  const tooMany=Array.from({length:MAX_TRUSTED_ACTORS+1},(_,i)=>String(100000000000000000n+BigInt(i)));
  for(const bad of [tooMany,'111111111111111111',[1],['abc'],['0111111111111111111'],[null],{}])
    assert.throws(()=>validatePolicy({trustedActorIds:bad}),/trustedActorIds/,JSON.stringify(bad));
  for(const bad of [9,10001,50.5,'100'])assert.throws(()=>validatePolicy({trustedNukeScore:bad}),/trustedNukeScore/);
  assert.equal(validatePolicy({trustedNukeScore:10}).trustedNukeScore,10);
  assert.equal(validatePolicy({trustedNukeScore:10000}).trustedNukeScore,10000);
});

test('the trusted threshold can never be lower than the ordinary actor threshold',()=>{
  assert.equal(trustedThreshold({}),100);
  assert.equal(trustedThreshold({nukeScore:500}),500);
  assert.equal(trustedThreshold({nukeScore:10,trustedNukeScore:10}),10);
});

test('an untrusted ticket-style bot still trips at the default threshold, a trusted one does not',()=>{
  const untrusted=run('channel_delete',2,A,{});
  assert.equal(untrusted.find(f=>f.ruleId==='nuke.actor-burst')?.score,10);
  const trusted=run('channel_delete',2,A,{trustedActorIds:[A]});
  assert.deepEqual(trusted,[]);
  // Trust is per-account: another executor keeps the normal threshold.
  assert.equal(run('channel_delete',2,B,{trustedActorIds:[A]}).find(f=>f.ruleId==='nuke.actor-burst')?.actorId,B);
});

test('a trusted account is not exempt: it is an attacker once it reaches the raised threshold',()=>{
  assert.deepEqual(run('channel_delete',19,A,{trustedActorIds:[A]}).filter(f=>f.ruleId==='nuke.actor-burst'),[]);
  const found=run('channel_delete',20,A,{trustedActorIds:[A]}).find(f=>f.ruleId==='nuke.actor-burst');
  assert.equal(found.actorId,A);assert.equal(found.score,100);
  assert.match(found.reasons.join('\n'),/trusted/i);
  // The owner-chosen trusted score is honored.
  assert.ok(run('channel_delete',4,A,{trustedActorIds:[A],trustedNukeScore:20}).some(f=>f.ruleId==='nuke.actor-burst'));
  assert.ok(!run('channel_delete',3,A,{trustedActorIds:[A],trustedNukeScore:20}).some(f=>f.ruleId==='nuke.actor-burst'));
});

test('trusted bursts are excluded from the guild-wide aggregate',()=>{
  const burst=actor=>Array.from({length:5},(_,i)=>ev(`d-${actor}-${i}`,'channel_delete',actor));
  const untrusted=burst(A);
  assert.ok(evaluateDefense(untrusted,untrusted.at(-1),{}).some(f=>f.ruleId==='nuke.guild-burst'));
  assert.ok(!evaluateDefense(untrusted,untrusted.at(-1),{trustedActorIds:[A]}).some(f=>f.ruleId==='nuke.guild-burst'));
  // Untrusted evidence in the same window still counts toward the aggregate.
  const mixed=[...burst(A),...burst(B)];
  const guild=evaluateDefense(mixed,mixed.at(-1),{trustedActorIds:[A]}).find(f=>f.ruleId==='nuke.guild-burst');
  assert.equal(guild.score,25);
});

test('Spectrum Security’s own identity is never trusted even if the stored policy lists it',()=>{
  const own={details:{selfExecutor:true}};
  assert.ok(run('channel_delete',2,BOT,{trustedActorIds:[BOT]},own).some(f=>f.ruleId==='nuke.actor-burst'));
});

test('isTrustedBelowThreshold tolerates partial policies and fails closed on unknown scores',()=>{
  const policy={trustedActorIds:[A],trustedNukeScore:100,nukeScore:10};
  assert.equal(isTrustedBelowThreshold(policy,A,10),true);
  assert.equal(isTrustedBelowThreshold(policy,A,99),true);
  assert.equal(isTrustedBelowThreshold(policy,A,100),false);
  assert.equal(isTrustedBelowThreshold(policy,A,undefined),true);
  assert.equal(isTrustedBelowThreshold(policy,A,'abc'),true);
  assert.equal(isTrustedBelowThreshold(policy,B,10),false);
  for(const partial of [undefined,null,{},{trustedActorIds:'x'}])assert.equal(isTrustedBelowThreshold(partial,A,10),false);
});

test('new destructive signals have deterministic, deliberately small weights',()=>{
  const weights={role_create:1,webhook_delete:2,emoji_delete:1,sticker_delete:1,guild_update:1,member_prune:6};
  for(const [kind,weight] of Object.entries(weights)) {
    const previous=ev('a',kind,A,{occurredAt:NOW-1}),current=ev('b',kind,A);
    assert.equal(evaluateDefense([previous,current],current,{nukeScore:2})[0].score,weight*2,kind);
  }
  // A handful of emoji or sticker deletions is ordinary cleanup, not an incident.
  assert.deepEqual(run('emoji_delete',9,A,{}),[]);
  assert.ok(run('emoji_delete',10,A,{}).some(f=>f.ruleId==='nuke.actor-burst'));
  // A prune followed by one ordinary kick (8) stays below the default threshold of 10,
  // but a prune followed by a channel deletion (11) is a genuine multi-signal burst.
  const kick=[ev('p','member_prune',A,{targetId:null}),ev('k','member_kick',A)];
  assert.ok(!evaluateDefense(kick,kick.at(-1),{}).some(f=>f.ruleId==='nuke.actor-burst'));
  const wipe=[ev('p','member_prune',A,{targetId:null}),ev('c','channel_delete',A)];
  assert.equal(evaluateDefense(wipe,wipe.at(-1),{}).find(f=>f.ruleId==='nuke.actor-burst')?.score,11);
});

const guild={id:'guild',roles:{cache:new Map()}};
const entry=extra=>({id:'900',executorId:A,targetId:'target',createdTimestamp:NOW,action:AuditLogEvent.RoleCreate,changes:[],...extra});
test('audit normalization maps the new actions to signals',()=>{
  for(const [action,kind] of [[AuditLogEvent.RoleCreate,'role_create'],[AuditLogEvent.WebhookDelete,'webhook_delete'],
    [AuditLogEvent.EmojiDelete,'emoji_delete'],[AuditLogEvent.StickerDelete,'sticker_delete'],
    [AuditLogEvent.GuildUpdate,'guild_update'],[AuditLogEvent.MemberPrune,'member_prune']]) {
    const event=normalizeAuditEntry(entry({action}),guild,BOT,NOW);
    assert.equal(event.kind,kind);assert.equal(event.actorId,A);assert.equal(event.id,'audit:900');
  }
  const prune=normalizeAuditEntry(entry({action:AuditLogEvent.MemberPrune,targetId:null}),guild,BOT,NOW);
  assert.equal(prune.targetId,null);
  const update=normalizeAuditEntry(entry({action:AuditLogEvent.GuildUpdate,changes:[{key:'name'},{key:'vanity_url_code'},{key:7}]}),guild,BOT,NOW);
  assert.deepEqual(update.details.changedKeys,['name','vanity_url_code']);
});

test('Spectrum Security’s own role creation and guild edits are not scored, while its other new signals stay visible',()=>{
  for(const action of [AuditLogEvent.RoleCreate,AuditLogEvent.GuildUpdate])
    assert.equal(normalizeAuditEntry(entry({action,executorId:BOT}),guild,BOT,NOW),null);
  for(const [action,kind] of [[AuditLogEvent.WebhookDelete,'webhook_delete'],[AuditLogEvent.EmojiDelete,'emoji_delete'],
    [AuditLogEvent.StickerDelete,'sticker_delete'],[AuditLogEvent.MemberPrune,'member_prune']]) {
    const event=normalizeAuditEntry(entry({action,executorId:BOT}),guild,BOT,NOW);
    assert.equal(event.kind,kind);assert.equal(event.details.selfExecutor,true,kind);
  }
});

test('trust command is registered with an explicit action and no confirmation requirement for listing',()=>{
  const trust=defenseCommand.toJSON().options.find(option=>option.name==='trust');
  assert.ok(trust);
  const byName=Object.fromEntries(trust.options.map(option=>[option.name,option]));
  assert.equal(byName.action.required,true);
  assert.deepEqual(byName.action.choices.map(choice=>choice.value),['list','add','remove']);
  assert.equal(byName.user.type,6);assert.ok(!byName.user.required);assert.ok(!byName.confirm.required);
  const settings=defenseCommand.toJSON().options.find(option=>option.name==='settings').options.find(option=>option.name==='trusted_score');
  assert.equal(settings.min_value,10);assert.equal(settings.max_value,10000);
});

test('planTrustChange adds, removes and lists without ever trusting Spectrum Security or the owner',()=>{
  const base=validatePolicy({});
  const added=planTrustChange({policy:base,action:'add',userId:A,botId:BOT,ownerId:OWNER});
  assert.deepEqual(added.trusted,[A]);assert.match(added.message,/threshold is now 100 instead of 10/);
  const withA=validatePolicy({trustedActorIds:[A]});
  assert.match(planTrustChange({policy:withA,action:'add',userId:A,botId:BOT,ownerId:OWNER}).message,/already/);
  assert.deepEqual(planTrustChange({policy:withA,action:'remove',userId:A,botId:BOT,ownerId:OWNER}).trusted,[]);
  assert.equal(planTrustChange({policy:base,action:'remove',userId:A,botId:BOT,ownerId:OWNER}).trusted,null);
  for(const userId of [BOT,OWNER,null,'not-an-id']) {
    const refused=planTrustChange({policy:base,action:'add',userId,botId:BOT,ownerId:OWNER});
    assert.equal(refused.trusted,null,String(userId));
  }
  assert.match(planTrustChange({policy:base,action:'add',userId:BOT,botId:BOT,ownerId:OWNER}).message,/own identity/);
  assert.equal(planTrustChange({policy:base,action:'bogus',userId:A}).trusted,null);
  const listed=planTrustChange({policy:withA,action:'list'});
  assert.equal(listed.trusted,null);assert.match(listed.message,new RegExp(A));
  assert.match(planTrustChange({policy:base,action:'list'}).message,/No trusted accounts/);
  const full=validatePolicy({trustedActorIds:Array.from({length:MAX_TRUSTED_ACTORS},(_,i)=>String(500000000000000000n+BigInt(i)))});
  assert.match(planTrustChange({policy:full,action:'add',userId:A,botId:BOT,ownerId:OWNER}).message,/full/);
  // The produced list always survives policy validation.
  assert.deepEqual(validatePolicy({trustedActorIds:added.trusted}).trustedActorIds,[A]);
});
