import test from 'node:test';
import assert from 'node:assert/strict';
import {createBotSpamMonitor} from '../src/security/bot-spam.js';
import {evaluateDefense} from '../src/core/defense-policy.js';

function fixture(options={}) {
  const state={now:1_800_000_000_000},calls=[],signals=[],logs=[],bans=[],alerts=[],scores=[],cleanups=[];let insideLock=false;
  const cfg={enabled:1,spam_enabled:1,spam_threshold:12,spam_window_seconds:8,spam_score_threshold:60,spam_score_window_seconds:60,...options.cfg};
  const fresh={...cfg,...options.fresh};
  const guild={id:'123456789012345678',ownerId:'owner',client:{user:{id:'sentinel'}}};
  const member={id:'attacking-bot',guild,user:{id:'attacking-bot',bot:options.accountIsBot!==false},joinedTimestamp:state.now-86400_000,
    permissions:{has:()=>false}};
  const policy={mode:'enforce',banUserAttackers:options.banUsers===true};
  const incoming={...member,user:{...member.user}};
  guild.members={fetch:async value=>{assert.deepEqual(value,{user:member.id,force:true});calls.push('member:fetch');return member;}};
  const db={execute:async(sql,args)=>{
    if(sql.startsWith('INSERT INTO security_events')){assert.equal(args[2],'message_rate_score_updated');scores.push(JSON.parse(args[3]));return [{affectedRows:1}];}
    calls.push('config:read');assert.match(sql,/^SELECT \* FROM guild_security/);assert.deepEqual(args,[guild.id]);return [[fresh]];}};
  const monitor=createBotSpamMonitor({guildConfig:async()=>cfg,now:()=>state.now,log:(...values)=>logs.push(values),
    defenseConfig:async(id,connection)=>{calls.push(connection?'policy:fresh':'policy:cached');return {policy};},
    withGuildLock:async(id,callback,settings)=>{assert.equal(id,guild.id);assert.equal(settings.priority,40);insideLock=true;try{return await callback(db);}finally{insideLock=false;}},
    processDefenseSignal:async(g,event,connection)=>{assert.equal(g,guild);assert.equal(connection,db);calls.push('signal');signals.push(event);if(options.failProcess)throw new Error('Response uncertain');},
    banMessageSpammer:async(g,evidence,connection)=>{assert.equal(g,guild);assert.equal(connection,db);calls.push('ban');bans.push(evidence);
      if(options.failBan)throw new Error('Ban response uncertain');return {status:options.banStatus||'applied',message:'Test workflow result'};},
    enqueueSpamCleanup:async(g,evidence)=>{assert.equal(insideLock,false);assert.equal(g,guild);calls.push('cleanup');cleanups.push(evidence);if(options.failCleanup)throw new Error('Cleanup unavailable');return {status:'queued',jobId:'test-job'};},
    sendSecurityAlert:async(...args)=>{alerts.push(args);if(options.trackEffects)calls.push('alert');if(options.failAlert)throw new Error('Alert delivery unavailable');return {queued:true};},
    ...options.services});
  const ids=new Map();let serial=0;
  const message=(label,patch={})=>{
    if(!ids.has(label))ids.set(label,(((BigInt(state.now)-1420070400000n)<<22n)|BigInt(++serial)).toString());
    return {id:ids.get(label),guild,channelId:'423456789012345678',client:guild.client,author:{id:member.id,bot:incoming.user.bot},member:incoming,createdTimestamp:state.now,...patch};
  };
  async function burst(start=0,count=12){let value;for(let index=start;index<start+count;index++)value=await monitor.onBotMessageSecurity(message(`message-${index}`));return value;}
  return {state,calls,signals,logs,cfg,fresh,guild,member,incoming,db,monitor,message,burst,policy,bans,alerts,scores,cleanups};
}

test('bot monitoring requires distinct metadata-only messages and never reads content',async()=>{
  const f=fixture();
  for(let i=0;i<11;i++) {
    const message=f.message(`message-${i}`);Object.defineProperty(message,'content',{get(){throw new Error('Content must not be read');}});
    assert.equal((await f.monitor.onBotMessageSecurity(message)).action,'below_threshold');
  }
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-11'))).action,'defense_signal');
  assert.equal(f.signals.length,1);assert.equal(f.signals[0].kind,'bot_message_spam');
  assert.equal(f.signals[0].actorId,f.member.id);assert.equal(f.signals[0].details.count,12);
  assert.equal(f.signals[0].details.messageIds.length,12);assert.equal(f.signals[0].details.membershipMs,f.member.joinedTimestamp);
  assert.deepEqual(f.calls,['config:read','member:fetch','signal']);
});

test('separate consumed bursts can establish actor evidence but overlapping messages cannot',async()=>{
  const f=fixture();await f.burst();
  for(let i=0;i<12;i++)assert.equal((await f.monitor.onBotMessageSecurity(f.message(`message-${i}`))).action,'duplicate');
  assert.equal((await f.burst(12,11)).action,'below_threshold');assert.equal(f.signals.length,1);
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-23'))).action,'defense_signal');
  assert.equal(f.signals.length,2);
  assert.equal(f.signals[0].details.messageIds.some(id=>f.signals[1].details.messageIds.includes(id)),false);
  const findings=evaluateDefense(f.signals,f.signals.at(-1));
  assert.equal(findings[0].ruleId,'nuke.actor-burst');assert.equal(findings[0].actorId,f.member.id);assert.equal(findings[0].score,12);
});

test('a minimum ten-message burst applies even to low configured human spam thresholds',async()=>{
  const f=fixture({cfg:{spam_threshold:1}});
  assert.equal((await f.burst(0,9)).action,'below_threshold');
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-9'))).action,'defense_signal');
  assert.equal(f.signals[0].details.count,10);
});

test('fresh thresholds and enabled settings override cached candidates',async()=>{
  const disabled=fixture({fresh:{spam_enabled:0}});assert.equal((await disabled.burst()).action,'disabled');assert.equal(disabled.signals.length,0);
  const raised=fixture({fresh:{spam_threshold:20}});assert.equal((await raised.burst()).action,'policy_changed');
  assert.equal(raised.signals.length,0);assert.equal((await raised.burst(12,8)).action,'defense_signal');assert.equal(raised.signals[0].details.count,20);
});

test('old samples outside the fresh window cannot authorize a spam signal',async()=>{
  const f=fixture();await f.burst(0,11);f.state.now+=8001;
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-11'))).action,'below_threshold');assert.equal(f.signals.length,0);
});

test('fresh bot identity and exact membership are required before entering defense',async()=>{
  for(const [mutate,expected] of [
    [f=>{f.member.joinedTimestamp++;},'membership_changed'],[f=>{f.member.user.bot=false;},'membership_changed'],[f=>{f.member.guild={id:'other'};},'membership_changed'],
    [f=>{f.guild.ownerId=f.member.id;},'ignored'],[f=>{f.member.id='different';},'membership_changed']
  ]) {
    const f=fixture();await f.burst(0,11);mutate(f);
    // The SDK request still targets the received author ID, regardless of a
    // malformed returned object's identity.
    f.guild.members.fetch=async()=>f.member;
    assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-11',{author:{id:'attacking-bot',bot:true}}))).action,expected);
    assert.equal(f.signals.length,0);
  }
});

test('human, own-bot, webhook, system and incomplete member messages are ignored',async()=>{
  const f=fixture();
  for(const patch of [
    {author:{id:f.member.id,bot:false}},
    {author:{id:'sentinel',bot:true},member:{...f.incoming,id:'sentinel'}},
    {webhookId:'webhook'}, {system:true}, {member:null}, {member:{...f.incoming,joinedTimestamp:null}},
    {member:{...f.incoming,user:{bot:false}}}, {member:{...f.incoming,id:'unrelated'}}
  ])assert.equal((await f.monitor.onBotMessageSecurity(f.message('ignored',patch))).action,'ignored');
  assert.equal(f.calls.length,0);assert.equal(f.monitor.stateSizes().messages,0);
  delete f.guild.client;
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('identity-unknown',{client:null}))).action,'ignored');
});

test('stale or future messages and duplicate deliveries never inflate bursts',async()=>{
  const f=fixture();
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('old',{createdTimestamp:f.state.now-120_001}))).action,'stale_message');
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('future',{createdTimestamp:f.state.now+1}))).action,'stale_message');
  await f.monitor.onBotMessageSecurity(f.message('single'));
  for(let i=0;i<20;i++)assert.equal((await f.monitor.onBotMessageSecurity(f.message('single'))).action,'duplicate');
  assert.equal(f.signals.length,0);
});

test('an uncertain defense response consumes its evidence and cannot be blindly repeated',async()=>{
  const f=fixture({failProcess:true});await assert.rejects(f.burst(),/uncertain/);
  assert.equal(f.signals.length,1);
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('next'))).action,'below_threshold');
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-11'))).action,'duplicate');
  assert.equal(f.signals.length,1);
});

test('concurrent messages cannot launch duplicate work using an in-flight cohort',async()=>{
  let release;const gate=new Promise(resolve=>{release=resolve;});
  let lockCalls=0;
  const f=fixture({services:{withGuildLock:async(id,callback)=>{lockCalls++;await gate;return callback(f.db);}}});
  await f.burst(0,11);
  const first=f.monitor.onBotMessageSecurity(f.message('message-11'));
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-12'))).action,'pending');
  release();assert.equal((await first).action,'defense_signal');assert.equal(lockCalls,1);assert.equal(f.signals.length,1);
});

test('cohorts arriving during the first member lookup drain without another Gateway message',async()=>{
  let release;const gate=new Promise(resolve=>{release=resolve;});
  const f=fixture();let lookups=0,locks=0,inside=false;
  f.guild.members.fetch=async()=>{lookups++;if(lookups===1)await gate;return f.member;};
  const monitor=createBotSpamMonitor({guildConfig:async()=>f.cfg,now:()=>f.state.now,log:()=>{},
    withGuildLock:async(id,callback,options)=>{assert.equal(options.priority,40);assert.equal(inside,false);inside=true;locks++;try{return await callback(f.db);}finally{inside=false;}},
    processDefenseSignal:async(g,event)=>{f.signals.push(event);}});
  for(let i=0;i<11;i++)await monitor.onBotMessageSecurity(f.message(`message-${i}`));
  const inFlight=monitor.onBotMessageSecurity(f.message('message-11'));
  await new Promise(resolve=>setImmediate(resolve));
  for(let i=12;i<24;i++)assert.equal((await monitor.onBotMessageSecurity(f.message(`message-${i}`))).action,'pending');
  release();const result=await inFlight;
  assert.equal(result.signalsProduced,2);assert.equal(f.signals.length,2);assert.equal(locks,2);assert.equal(lookups,2);
  const ids=f.signals.flatMap(event=>event.details.messageIds);
  assert.equal(ids.length,24);assert.equal(new Set(ids).size,24);
  assert.equal(evaluateDefense(f.signals,f.signals.at(-1))[0].ruleId,'nuke.actor-burst');
});

test('draining is bounded and rechecks changed policy and member absence between cohorts',async()=>{
  for(const change of ['disabled','member_absent','budget']) {
    let release;const gate=new Promise(resolve=>{release=resolve;});
    const f=fixture({cfg:{spam_threshold:10}});let processed=0,locks=0;
    f.guild.members.fetch=async()=>{if(change==='member_absent'&&processed)throw Object.assign(new Error('Unknown member'),{code:10007});return f.member;};
    const monitor=createBotSpamMonitor({guildConfig:async()=>f.cfg,now:()=>f.state.now,log:()=>{},
      withGuildLock:async(id,callback)=>{locks++;if(locks===1)await gate;return callback(f.db);},
      processDefenseSignal:async(g,event)=>{processed++;f.signals.push(event);if(change==='disabled')f.fresh.spam_enabled=0;}});
    for(let i=0;i<9;i++)await monitor.onBotMessageSecurity(f.message(`message-${i}`));
    const pending=monitor.onBotMessageSecurity(f.message('message-9'));
    await new Promise(resolve=>setImmediate(resolve));
    for(let i=10;i<100;i++)await monitor.onBotMessageSecurity(f.message(`message-${i}`));
    release();const result=await pending;
    assert.equal(result.signalsProduced,change==='budget'?5:1);
    assert.ok(locks<=5);
    const ids=f.signals.flatMap(event=>event.details.messageIds);assert.equal(new Set(ids).size,ids.length);
    if(change!=='budget')assert.equal(result.stoppedReason,change==='disabled'?'disabled':'membership_changed');
  }
});

test('bot state and message deduplication are bounded and expire without per-member timers',async()=>{
  const f=fixture({services:{maxMessages:1,maxUsers:1}});
  await f.monitor.onBotMessageSecurity(f.message('one'));
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('two'))).action,'capacity');
  assert.deepEqual(f.monitor.stateSizes(),{users:1,messages:1});assert.equal(f.logs.length,1);
  f.state.now+=120_001;f.monitor.pruneBotSpamCounters();assert.deepEqual(f.monitor.stateSizes(),{users:0,messages:0});
});

test('disabled or malformed bot spam settings cannot emit enforcement evidence',async()=>{
  for(const cfg of [{enabled:0},{spam_enabled:0},{spam_threshold:0},{spam_window_seconds:61},{spam_threshold:'not-a-number'}]) {
    const f=fixture({cfg});assert.equal((await f.burst()).action,'disabled');assert.equal(f.signals.length,0);
  }
  for(const limits of [{maxMessages:0},{maxUsers:-1},{maxUsers:Infinity}])assert.throws(()=>createBotSpamMonitor(limits),/limits/);
});

test('ordinary user accounts are ignored by this escalation path until owner policy opts in',async()=>{
  const f=fixture({accountIsBot:false});
  assert.equal((await f.burst(0,24)).action,'ignored');assert.equal(f.signals.length,0);
  assert.equal(f.calls.filter(value=>value==='policy:cached').length,1);
  assert.equal(f.calls.filter(value=>value==='policy:fresh').length,0);
  assert.equal(f.monitor.stateSizes().messages,0);
});

test('opted-in user accounts produce behavior evidence from two separate cohorts without claiming automation',async()=>{
  const f=fixture({accountIsBot:false,banUsers:true});
  assert.equal((await f.burst()).action,'defense_signal');
  assert.equal((await f.burst(12,12)).action,'defense_signal');
  assert.equal(f.signals.length,2);assert.equal(f.calls.filter(value=>value==='policy:cached').length,1);
  assert.equal(f.calls.filter(value=>value==='policy:fresh').length,2);
  assert.equal(f.signals[0].details.accountType,'user');assert.equal(f.signals[0].actorId,f.member.id);
  assert.equal(Object.hasOwn(f.signals[0].details,'isSelfbot'),false);
  assert.equal(evaluateDefense(f.signals,f.signals.at(-1))[0].ruleId,'nuke.actor-burst');
  assert.equal(new Set(f.signals.flatMap(signal=>signal.details.messageIds)).size,24);
});

test('disabling user-account bans after the cached lookup blocks a ready cohort at the fresh check',async()=>{
  const f=fixture({accountIsBot:false,banUsers:true});await f.burst(0,11);
  f.policy.banUserAttackers=false;
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-11'))).action,'user_account_bans_disabled');
  assert.equal(f.signals.length,0);assert.ok(!f.calls.includes('member:fetch'));
});

test('the user policy candidate cache expires after five seconds and fails closed at capacity',async()=>{
  let lookups=0;const f=fixture({accountIsBot:false,banUsers:true,services:{maxPolicyGuilds:1,
    defenseConfig:async()=>{lookups++;return {policy:{banUserAttackers:true}};}}});
  await f.monitor.onBotMessageSecurity(f.message('one'));assert.equal(lookups,1);
  const otherGuild={...f.guild,id:'223456789012345678'};
  const other={...f.incoming,guild:otherGuild};
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('other',{guild:otherGuild,member:other}))).action,'capacity');
  assert.equal(lookups,1);assert.equal(f.monitor.policyCacheSize(),1);
  f.state.now+=5001;
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('other-new',{guild:otherGuild,member:other}))).action,'below_threshold');
  assert.equal(lookups,2);assert.equal(f.monitor.policyCacheSize(),1);
});

test('concurrent user messages share one pending candidate-policy lookup and failures remain closed',async()=>{
  let release;const gate=new Promise(resolve=>{release=resolve;});let lookups=0;
  const f=fixture({accountIsBot:false,services:{defenseConfig:()=>{lookups++;return gate;}}});
  const calls=Array.from({length:9},(_,index)=>f.monitor.onBotMessageSecurity(f.message(`concurrent-${index}`)));
  await new Promise(resolve=>setImmediate(resolve));assert.equal(lookups,1);assert.equal(f.monitor.policyCacheSize(),1);
  release({policy:{banUserAttackers:false}});assert.ok((await Promise.all(calls)).every(result=>result.action==='ignored'));
  assert.equal(f.signals.length,0);
  let failures=0;const failed=fixture({accountIsBot:false,services:{defenseConfig:()=>{failures++;throw new Error('Database unavailable');}}});
  assert.equal((await failed.burst(0,12)).action,'ignored');assert.equal(failures,1);assert.equal(failed.signals.length,0);
  failed.state.now+=5001;
  assert.equal((await failed.monitor.onBotMessageSecurity(failed.message('retry'))).action,'ignored');assert.equal(failures,2);
});

test('explicit spam ban routes one configured distinct burst to the ban workflow for bots and ordinary accounts',async()=>{
  for(const accountIsBot of [true,false]) {
    const f=fixture({accountIsBot,cfg:{spam_action:'ban',spam_threshold:5}});f.policy.mode='observe';
    assert.equal((await f.burst(0,4)).action,'below_threshold');assert.equal(f.bans.length,0);
    const result=await f.monitor.onBotMessageSecurity(f.message('message-4'));
    assert.equal(result.action,'ban');assert.equal(result.signalsProduced,0);assert.equal(f.bans.length,1);assert.equal(f.signals.length,0);
    const messageIds=Array.from({length:5},(_,index)=>f.message(`message-${index}`).id);
    assert.deepEqual(f.bans[0],{actorId:f.member.id,membershipMs:f.member.joinedTimestamp,messageId:messageIds.at(-1),
      messageIds,count:5,windowSeconds:8,bursts:[{messageIds}],score:60,scoreThreshold:60,scoreWindowSeconds:60});
    assert.equal(f.scores[0].score,60);
    assert.equal(f.calls.some(value=>value.startsWith('policy:')),false);
    assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-4'))).action,'duplicate');assert.equal(f.bans.length,1);
  }
});

test('explicit spam-ban routing honors current settings, membership and human staff exemptions',async()=>{
  for(const change of ['disabled','mode_changed','membership','staff']) {
    const f=fixture({accountIsBot:false,cfg:{spam_action:'ban',spam_threshold:5}});await f.burst(0,4);
    if(change==='disabled')f.fresh.spam_enabled=0;
    if(change==='mode_changed')f.fresh.spam_action='log';
    if(change==='membership')f.member.joinedTimestamp++;
    if(change==='staff')f.member.permissions={has:value=>value==='ManageMessages'};
    const result=await f.monitor.onBotMessageSecurity(f.message('message-4'));
    assert.equal(result.action,{disabled:'disabled',mode_changed:'user_account_bans_disabled',membership:'membership_changed',staff:'staff_exempt'}[change]);
    assert.equal(f.bans.length,0);assert.equal(f.signals.length,0);
  }
  const staff=fixture({accountIsBot:false,cfg:{spam_action:'ban',spam_threshold:5}});
  staff.incoming.permissions={has:value=>value==='Administrator'};
  assert.equal((await staff.burst(0,5)).action,'staff_exempt');assert.equal(staff.bans.length,0);
});

test('fresh switch to explicit ban cannot also emit a defense signal',async()=>{
  const f=fixture({cfg:{spam_action:'log',spam_threshold:12},fresh:{spam_action:'ban',spam_threshold:5}});
  assert.equal((await f.burst()).action,'ban');assert.equal(f.bans.length,1);assert.equal(f.bans[0].count,5);assert.equal(f.signals.length,0);
});

test('concurrent queued messages do not invoke a second ban workflow or anti-nuke escalation',async()=>{
  let release;const gate=new Promise(resolve=>{release=resolve;});
  const f=fixture({cfg:{spam_action:'ban',spam_threshold:5},services:{banMessageSpammer:async(g,evidence)=>{f.bans.push(evidence);await gate;return {status:'applied'};}}});
  await f.burst(0,4);const pending=f.monitor.onBotMessageSecurity(f.message('message-4'));
  await new Promise(resolve=>setImmediate(resolve));
  for(let index=5;index<25;index++)assert.equal((await f.monitor.onBotMessageSecurity(f.message(`message-${index}`))).action,'pending');
  release();assert.equal((await pending).action,'ban');assert.equal(f.bans.length,1);assert.equal(f.signals.length,0);
});

test('uncertain or blocked spam bans retain their outcome without reusing a consumed burst',async()=>{
  for(const status of ['review','disabled','blocked']) {
    const f=fixture({cfg:{spam_action:'ban',spam_threshold:5},banStatus:status});
    assert.equal((await f.burst(0,5)).action,`ban_${status}`);assert.equal(f.bans.length,1);assert.equal(f.signals.length,0);
  }
  const failed=fixture({cfg:{spam_action:'ban',spam_threshold:5},failBan:true});
  assert.equal((await failed.burst(0,5)).action,'ban_review');
  assert.equal((await failed.monitor.onBotMessageSecurity(failed.message('message-4'))).action,'duplicate');
  assert.equal((await failed.monitor.onBotMessageSecurity(failed.message('next'))).action,'below_threshold');
  assert.equal(failed.bans.length,1);assert.equal(failed.signals.length,0);
});

test('a spam-ban notification failure preserves the confirmed result and cannot retry the ban',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_threshold:5,alert_channel_id:'private-alert'},failAlert:true});
  const result=await f.burst(0,5);
  assert.equal(result.action,'ban');assert.equal(f.bans.length,1);assert.equal(f.alerts.length,1);
  assert.equal(f.alerts[0][1],'spam');assert.deepEqual(f.alerts[0][3],{fallbackChannelId:'private-alert'});
  assert.match(f.alerts[0][2],/Status: applied/);assert.equal(f.logs.at(-1)[1],'spam_ban_alert_failed');
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-4'))).action,'duplicate');assert.equal(f.bans.length,1);
});

test('a received bot membership survives cache-accessor eviction during the configuration await',async()=>{
  let f,cachedMember,evict=false,reads=0;
  f=fixture({services:{guildConfig:async()=>{if(evict)cachedMember=null;return f.cfg;}}});
  await f.burst(0,11);cachedMember=f.incoming;evict=true;
  const message=f.message('message-11');
  // discord.js Message.member resolves the bounded guild member cache each time.
  Object.defineProperty(message,'member',{get(){reads++;return cachedMember;}});
  assert.equal((await f.monitor.onBotMessageSecurity(message)).action,'defense_signal');
  assert.equal(cachedMember,null);assert.equal(reads,1);assert.equal(f.signals.length,1);
  assert.equal(f.signals[0].details.membershipMs,f.member.joinedTimestamp);
  assert.ok(f.calls.includes('member:fetch'),'Fresh membership still authorizes the signal');
});

test('opted-in user membership survives cache eviction during a refreshed policy lookup',async()=>{
  let f,cachedMember,evict=false,reads=0;
  f=fixture({accountIsBot:false,banUsers:true,services:{defenseConfig:async(id,db)=>{
    if(!db&&evict)cachedMember=null;
    return {policy:f.policy};
  }}});
  await f.burst(0,11);f.state.now+=5001;cachedMember=f.incoming;evict=true;
  const message=f.message('message-11');
  Object.defineProperty(message,'member',{get(){reads++;return cachedMember;}});
  assert.equal((await f.monitor.onBotMessageSecurity(message)).action,'defense_signal');
  assert.equal(cachedMember,null);assert.equal(reads,1);assert.equal(f.signals.length,1);
  assert.equal(f.signals[0].details.accountType,'user');
  assert.equal(f.signals[0].details.membershipMs,f.member.joinedTimestamp);
});

test('the received membership timestamp cannot be rebound by a cache-object update during an await',async()=>{
  let f,rejoin=false;
  f=fixture({services:{guildConfig:async()=>{
    if(rejoin){f.incoming.joinedTimestamp++;f.member.joinedTimestamp=f.incoming.joinedTimestamp;}
    return f.cfg;
  }}});
  await f.burst(0,11);rejoin=true;
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-11'))).action,'membership_changed');
  assert.equal(f.signals.length,0);
});

test('default explicit spam scoring requires two independently consumed bursts before a ban',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_score_threshold:100}});
  const first=await f.burst();assert.equal(first.action,'score_updated');assert.equal(first.score,60);
  assert.equal(f.bans.length,0);assert.equal(f.scores.length,1);assert.equal(f.scores[0].qualifies,false);
  const second=await f.burst(12,12);assert.equal(second.action,'ban');assert.equal(second.score,120);
  assert.equal(f.bans.length,1);assert.equal(f.bans[0].count,24);assert.equal(f.bans[0].bursts.length,2);
  assert.equal(new Set(f.bans[0].messageIds).size,24);assert.equal(f.signals.length,0);
  assert.equal(f.calls.filter(value=>value==='member:fetch').length,2);
});

test('spam scores decay and a faded burst cannot combine with an isolated later burst to ban',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_score_threshold:100}});
  await f.burst();f.state.now+=30_000;
  const second=await f.burst(12,12);assert.equal(second.action,'score_updated');assert.equal(second.score,90);assert.equal(f.bans.length,0);
  f.state.now+=60_001;
  const third=await f.burst(24,12);assert.equal(third.action,'score_updated');assert.equal(third.score,60);assert.equal(third.count,12);
  assert.equal(f.bans.length,0);
});

test('duplicate spam messages never accumulate another score cohort',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_score_threshold:100}});await f.burst();
  for(let index=0;index<12;index++)assert.equal((await f.monitor.onBotMessageSecurity(f.message(`message-${index}`))).action,'duplicate');
  assert.equal(f.scores.length,1);assert.equal(f.scores[0].score,60);assert.equal(f.bans.length,0);
  assert.equal((await f.burst(12,11)).action,'below_threshold');assert.equal(f.scores.length,1);
});

test('score policy changes reset older heat and require fresh cohorts for the revised settings',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_score_threshold:100}});await f.burst();
  f.cfg.spam_score_window_seconds=120;f.fresh.spam_score_window_seconds=120;
  const second=await f.burst(12,12);assert.equal(second.action,'score_updated');assert.equal(second.score,60);assert.equal(f.bans.length,0);
  assert.equal((await f.burst(24,12)).action,'ban');assert.equal(f.bans.length,1);assert.equal(f.bans[0].scoreWindowSeconds,120);
});

test('a rejoined membership cannot inherit the previous spam score',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_score_threshold:100}});await f.burst();
  f.state.now+=1000;f.member.joinedTimestamp=f.state.now;f.incoming.joinedTimestamp=f.state.now;
  const result=await f.burst(12,12);assert.equal(result.action,'score_updated');assert.equal(result.score,60);assert.equal(f.bans.length,0);
});

test('concurrent messages drain scoring cohorts and call the ban workflow exactly once',async()=>{
  let release;const waiting=new Promise(resolve=>{release=resolve;});let lookups=0;
  const f=fixture({cfg:{spam_action:'ban',spam_score_threshold:100}});
  f.guild.members.fetch=async()=>{if(++lookups===1)await waiting;return f.member;};
  await f.burst(0,11);const pending=f.monitor.onBotMessageSecurity(f.message('message-11'));
  await new Promise(resolve=>setImmediate(resolve));
  for(let index=12;index<48;index++)assert.equal((await f.monitor.onBotMessageSecurity(f.message(`message-${index}`))).action,'pending');
  release();const result=await pending;
  assert.equal(result.action,'ban');assert.equal(f.bans.length,1);assert.equal(f.bans[0].count,24);
  assert.equal(f.scores.length,2);assert.equal(f.scores[0].score,60);assert.equal(f.scores[1].score,120);assert.equal(f.signals.length,0);
});

test('score journals must persist before the ban workflow may run',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_score_threshold:100}}),execute=f.db.execute;
  f.db.execute=async(sql,args)=>{if(sql.startsWith('INSERT INTO security_events'))throw new Error('Score journal unavailable');return execute(sql,args);};
  await assert.rejects(f.burst(),/Score journal unavailable/);assert.equal(f.bans.length,0);assert.equal(f.scores.length,0);
});

test('malformed explicit score policy is disabled instead of allowing a one-burst ban',async()=>{
  for(const cfg of [{spam_score_threshold:59},{spam_score_threshold:601},{spam_score_window_seconds:9},{spam_score_window_seconds:121}]) {
    const f=fixture({cfg:{spam_action:'ban',...cfg}});assert.equal((await f.burst()).action,'disabled');assert.equal(f.bans.length,0);
  }
});


test('a full aged score history permits the next cohort to replace its oldest burst',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_threshold:100,spam_score_threshold:600}});
  for(let index=0;index<10;index++) {
    if(index)f.state.now+=1000;
    const result=await f.burst(index*100,100);
    assert.equal(result.action,'score_updated');assert.ok(result.score<600);
  }
  assert.equal(f.scores.at(-1).count,1000);assert.equal(f.bans.length,0);
  const oldest=new Set(f.scores[0].messageIds);
  f.state.now+=1000;
  const replacement=await f.burst(1000,100);
  assert.equal(replacement.action,'score_updated');assert.ok(replacement.score<600);
  assert.equal(replacement.count,1000);assert.equal(f.scores.length,11);
  assert.equal(f.scores.at(-1).messageIds.some(id=>oldest.has(id)),false,
    'the new cohort rolls out the oldest proof instead of waiting for its expiry');
  assert.equal(f.logs.some(event=>event[1]==='bot_spam_cohort_capacity'),false);assert.equal(f.bans.length,0);
});

test('scored bot bans queue only their exact cross-channel spam IDs after the ban and before alert delivery',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_delete_messages:1,spam_threshold:5,spam_score_threshold:100},trackEffects:true});
  const first=[],second=[];
  for(let index=0;index<5;index++){
    const message=f.message(`cleanup-first-${index}`,{channelId:'523456789012345678'});first.push(message.id);
    await f.monitor.onBotMessageSecurity(message);
  }
  assert.equal(f.cleanups.length,0);let result;
  for(let index=0;index<5;index++){
    const message=f.message(`cleanup-second-${index}`,{channelId:'623456789012345678'});second.push(message.id);
    result=await f.monitor.onBotMessageSecurity(message);
  }
  assert.equal(result.action,'ban');assert.equal(f.bans.length,1);assert.equal(f.cleanups.length,1);
  assert.deepEqual(result.cleanup,{status:'queued',jobId:'test-job'});const evidence=f.cleanups[0];
  assert.equal(evidence.accountType,'bot');assert.equal(evidence.actorId,f.member.id);assert.equal(evidence.triggeredAt,f.state.now);
  assert.deepEqual(evidence.bursts,[{messageIds:first},{messageIds:second}]);
  assert.deepEqual(evidence.messages,[...first.map(messageId=>({messageId,channelId:'523456789012345678'})),
    ...second.map(messageId=>({messageId,channelId:'623456789012345678'}))]);
  assert.ok(f.calls.indexOf('ban')<f.calls.indexOf('cleanup'));assert.ok(f.calls.indexOf('cleanup')<f.calls.indexOf('alert'));
  assert.equal(Object.hasOwn(f.bans[0],'messages'),false,'cleanup evidence cannot alter strict ban authorization input');
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('cleanup-second-4'))).action,'duplicate');assert.equal(f.cleanups.length,1);
});

test('cleanup error and alert error cannot change a confirmed bot ban or repeat its request',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_delete_messages:1,spam_threshold:5},failCleanup:true,failAlert:true});
  const result=await f.burst(0,5);assert.equal(result.action,'ban');assert.equal(result.cleanup.status,'review');
  assert.equal(f.bans.length,1);assert.equal(f.cleanups.length,1);assert.equal(f.alerts.length,1);
  assert.ok(f.logs.some(row=>row[1]==='spam_cleanup_enqueue_failed'));assert.ok(f.logs.some(row=>row[1]==='spam_ban_alert_failed'));
  assert.equal((await f.monitor.onBotMessageSecurity(f.message('message-4'))).action,'duplicate');assert.equal(f.bans.length,1);
});

test('blocked or uncertain ban responses can still clean the already-qualified spam evidence',async()=>{
  for(const options of [{banStatus:'blocked'},{banStatus:'review'},{failBan:true}]){
    const f=fixture({...options,cfg:{spam_action:'ban',spam_delete_messages:1,spam_threshold:5}});
    const result=await f.burst(0,5);assert.equal(result.action,options.banStatus==='blocked'?'ban_blocked':'ban_review');
    assert.equal(f.bans.length,1);assert.equal(f.cleanups.length,1);assert.equal(f.cleanups[0].messages.length,5);
  }
});

test('bot anti-nuke message signals also receive independent scored cleanup without requiring explicit spam-ban mode',async()=>{
  const f=fixture({cfg:{spam_action:'log',spam_delete_messages:1,spam_score_threshold:100}});
  assert.equal((await f.burst()).action,'defense_signal');assert.equal(f.cleanups.length,0);
  const result=await f.burst(12,12);assert.equal(result.action,'defense_signal');assert.equal(f.signals.length,2);assert.equal(f.cleanups.length,1);
  assert.equal(f.cleanups[0].messages.length,24);assert.equal(f.cleanups[0].bursts.length,2);
  const human=fixture({accountIsBot:false,banUsers:true,cfg:{spam_action:'timeout',spam_delete_messages:1,spam_score_threshold:100}});
  await human.burst(0,24);assert.equal(human.signals.length,2);assert.equal(human.cleanups.length,0,'the human monitor owns human log/timeout cleanup');
});

test('cleanup respects its fresh disable flag and skips unbound channel IDs without weakening bot bans',async()=>{
  const off=fixture({cfg:{spam_action:'ban',spam_delete_messages:1,spam_threshold:5},fresh:{spam_delete_messages:0}});
  assert.equal((await off.burst(0,5)).action,'ban');assert.equal(off.cleanups.length,0);
  for(const channelId of [undefined,null,'invalid','[object Object]']){
    const f=fixture({cfg:{spam_action:'ban',spam_delete_messages:1,spam_threshold:5}});let result;
    for(let index=0;index<5;index++)result=await f.monitor.onBotMessageSecurity(f.message(`bad-channel-${index}`,{channelId}));
    assert.equal(result.action,'ban');assert.equal(f.bans.length,1);assert.equal(f.cleanups.length,0);
  }
});

test('the captured bot channel ID survives a changing cache accessor during configuration lookup',async()=>{
  let f,changed=false;f=fixture({cfg:{spam_action:'ban',spam_delete_messages:1,spam_threshold:5},
    services:{guildConfig:async()=>{changed=true;return f.cfg;}}});
  await f.burst(0,4);changed=false;let reads=0;
  const message=f.message('message-4');Object.defineProperty(message,'channelId',{get(){reads++;return changed?'623456789012345678':'523456789012345678';}});
  assert.equal((await f.monitor.onBotMessageSecurity(message)).action,'ban');assert.equal(reads,1);
  assert.equal(f.cleanups[0].messages.find(item=>item.messageId===message.id).channelId,'523456789012345678');
});

test('a sustained concurrent bot wave resumes ready evidence after its bounded drain fills the buffer',async()=>{
  const f=fixture({cfg:{spam_threshold:10}});let refill=true,serial=0;
  const monitor=createBotSpamMonitor({guildConfig:async()=>f.cfg,now:()=>f.state.now,log:()=>{},
    withGuildLock:async(id,callback)=>callback(f.db),
    processDefenseSignal:async(g,event)=>{
      f.signals.push(event);
      if(refill){
        const count=f.signals.length===1?100:10;
        for(let index=0;index<count;index++)await monitor.onBotMessageSecurity(f.message(`wave-${serial++}`));
      }
    }});
  for(let index=0;index<9;index++)await monitor.onBotMessageSecurity(f.message(`initial-${index}`));
  const initial=await monitor.onBotMessageSecurity(f.message('initial-9'));
  assert.equal(initial.signalsProduced,5);assert.equal(f.signals.length,5);
  refill=false;
  const overflow=f.message('overflow-trigger'),resumed=await monitor.onBotMessageSecurity(overflow);
  assert.equal(resumed.action,'defense_signal');assert.equal(resumed.signalsProduced,5);assert.equal(f.signals.length,10);
  const evidence=f.signals.flatMap(signal=>signal.details.messageIds);
  assert.equal(evidence.length,100);assert.equal(new Set(evidence).size,100);
  assert.equal(evidence.includes(overflow.id),false,'a capacity overflow is not invented as consumed evidence');
});

test('an explicit score can resume a full pending cohort without inventing another ban or message',async()=>{
  const f=fixture({cfg:{spam_action:'ban',spam_threshold:100,spam_score_threshold:600}});
  const execute=f.db.execute;let refill=true,serial=0;let monitor;
  f.db.execute=async(sql,args)=>{
    const result=await execute(sql,args);
    if(refill&&sql.startsWith('INSERT INTO security_events')){
      f.state.now+=1000;
      for(let index=0;index<100;index++)await monitor.onBotMessageSecurity(f.message(`score-wave-${serial++}`));
    }
    return result;
  };
  monitor=createBotSpamMonitor({guildConfig:async()=>f.cfg,now:()=>f.state.now,log:()=>{},
    withGuildLock:async(id,callback)=>callback(f.db),
    banMessageSpammer:async()=>{assert.fail('aged score history must not invent a qualifying ban');}});
  for(let index=0;index<99;index++)await monitor.onBotMessageSecurity(f.message(`score-initial-${index}`));
  const initial=await monitor.onBotMessageSecurity(f.message('score-initial-99'));
  assert.equal(initial.scoresProduced,10);assert.equal(f.scores.length,10);assert.ok(initial.score<600);
  refill=false;
  const overflow=f.message('score-overflow'),resumed=await monitor.onBotMessageSecurity(overflow);
  assert.equal(resumed.action,'score_updated');assert.equal(resumed.scoresProduced,1);assert.equal(f.scores.length,11);
  assert.equal(resumed.count,1000);assert.ok(resumed.score<600);
  assert.equal(f.scores.at(-1).messageIds.includes(overflow.id),false);
});

test('expired samples in a full bot buffer cannot prevent a fresh rate cohort',async()=>{
  const f=fixture({cfg:{spam_threshold:10}});let refill=true,serial=0;
  const monitor=createBotSpamMonitor({guildConfig:async()=>f.cfg,now:()=>f.state.now,log:()=>{},
    withGuildLock:async(id,callback)=>callback(f.db),processDefenseSignal:async(g,event)=>{
      f.signals.push(event);
      if(refill)for(let index=0;index<(f.signals.length===1?100:10);index++)
        await monitor.onBotMessageSecurity(f.message(`stale-wave-${serial++}`));
    }});
  for(let index=0;index<9;index++)await monitor.onBotMessageSecurity(f.message(`stale-initial-${index}`));
  await monitor.onBotMessageSecurity(f.message('stale-initial-9'));assert.equal(f.signals.length,5);
  refill=false;f.state.now+=8001;
  const fresh=[];
  for(let index=0;index<10;index++){
    const message=f.message(`fresh-after-full-${index}`);fresh.push(message.id);
    const result=await monitor.onBotMessageSecurity(message);
    assert.equal(result.action,index===9?'defense_signal':'below_threshold');
  }
  assert.deepEqual(f.signals.at(-1).details.messageIds,fresh);assert.equal(f.signals.length,6);
});
