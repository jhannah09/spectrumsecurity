import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {createSpamMonitor} from '../src/security/spam.js';
import {eligibleForSpamEnforcement,spamThresholdReached} from '../src/security/spam-policy.js';

function fixture(options={}) {
  const calls=[],logs=[],events=[],cleanups=[],alerts=[];let insideLock=false;
  const state={now:1_800_000_000_000,serial:0};
  const cfg={enabled:1,spam_enabled:1,spam_threshold:5,spam_window_seconds:8,spam_action:'log',
    spam_score_threshold:60,spam_score_window_seconds:60,alert_channel_id:null,...options.cfg};
  const fresh={...cfg,...options.fresh};
  const guild={id:'123456789012345678',ownerId:'owner',roles:{fetch:async()=>calls.push('roles:fetch')}};
  const member={id:'member',guild,user:{bot:false},joinedTimestamp:state.now-86400_000,
    permissions:{has:()=>false},moderatable:true,communicationDisabledUntilTimestamp:null,
    roles:{highest:{comparePositionTo:()=>-1}},
    timeout:async milliseconds=>{assert.equal(milliseconds,300_000);calls.push('timeout');}};
  const incoming={...member,permissions:{has:()=>false}};
  const me={permissions:{has:permission=>permission===P.ModerateMembers},roles:{highest:{}}};
  guild.members={fetch:async args=>{assert.deepEqual(args,{user:'member',force:true});calls.push('member:fetch');return member;},
    fetchMe:async args=>{assert.deepEqual(args,{force:true});calls.push('me:fetch');return me;}};
  const db={execute:async(sql,params)=>{
    if(sql.startsWith('SELECT')){calls.push('config:read');return [[fresh]];}
    assert.match(sql,/^INSERT INTO security_events/);calls.push(`journal:${params[2]}`);events.push({type:params[2],details:JSON.parse(params[3])});
    if(options.failEvent===params[2])throw new Error('Database unavailable');
    return [{affectedRows:1}];
  }};
  const monitor=createSpamMonitor({guildConfig:async()=>cfg,now:()=>state.now,log:(...args)=>logs.push(args),
    sendSecurityAlert:async(...args)=>{alerts.push(args);if(options.trackEffects)calls.push('alert');if(options.failAlert)throw new Error('Alert unavailable');return {queued:true};},
    enqueueSpamCleanup:async(g,evidence)=>{assert.equal(insideLock,false);assert.equal(g,guild);calls.push('cleanup');cleanups.push(evidence);if(options.failCleanup)throw new Error('Cleanup unavailable');return {status:'queued',jobId:'test-job'};},
    countTimeouts:async()=>0,withGuildLock:async(id,callback,settings)=>{assert.equal(id,guild.id);assert.equal(settings.priority,40);insideLock=true;try{return await callback(db);}finally{insideLock=false;}},
    ...(options.limits||{}),...options.services});
  const labels=new Map();
  function message(label=`message-${++state.serial}`,extra={}) {
    if(!labels.has(label))labels.set(label,{id:(((BigInt(state.now)-1420070400000n)<<22n)|BigInt(++state.serial)).toString(),at:state.now});
    const saved=labels.get(label);
    return {id:saved.id,guild,channelId:'423456789012345678',author:{id:'member',bot:false},member:incoming,createdTimestamp:saved.at,
      client:{user:{id:'bot'}},...extra};
  }
  async function burst(prefix=`burst-${++state.serial}`,count=cfg.spam_threshold) {
    const results=[];
    for(let index=0;index<count;index++)results.push(await monitor.onMessageSecurity(message(`${prefix}-${index}`)));
    return results.at(-1);
  }
  return {calls,logs,events,state,cfg,fresh,guild,member,incoming,me,db,monitor,message,burst,cleanups,alerts,trigger:()=>burst()};
}

test('configured single-burst scoring logs metadata without reading message content',async()=>{
  const f=fixture();
  for(let index=0;index<4;index++) {
    const message=f.message(`first-${index}`);Object.defineProperty(message,'content',{get(){throw new Error('Content must not be inspected');}});
    assert.equal((await f.monitor.onMessageSecurity(message)).action,'below_threshold');
  }
  const result=await f.monitor.onMessageSecurity(f.message('last'));
  assert.equal(result.action,'logged');assert.equal(result.count,5);assert.equal(result.score,60);
  assert.deepEqual(f.calls,['config:read','journal:message_rate_detected','journal:message_rate_alert']);
  assert.equal(f.events[0].details.scoreThreshold,60);assert.match(f.events[0].details.reasons[0],/spam score/);
});

test('default score100 requires two disjoint recent bursts before a timeout',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100}});
  const first=await f.burst('first');assert.equal(first.action,'score_updated');assert.equal(first.score,60);
  assert.ok(!f.calls.includes('timeout'));assert.equal(f.events[0].type,'message_rate_score_updated');
  const second=await f.burst('second');assert.equal(second.action,'timeout');assert.equal(second.score,120);assert.equal(second.count,10);
  assert.equal(f.calls.filter(value=>value==='timeout').length,1);
});

test('explicit spam-ban mode defers to the shared monitor without duplicate scoring or timeout',async()=>{
  const cached=fixture({cfg:{spam_action:'ban'}});
  assert.equal((await cached.trigger()).action,'ban_deferred');assert.deepEqual(cached.calls,[]);
  assert.deepEqual(cached.monitor.stateSizes(),{users:0,cooldowns:0,messages:0});
  const changed=fixture({cfg:{spam_action:'timeout'},fresh:{spam_action:'ban'}});
  assert.equal((await changed.trigger()).action,'ban_deferred');assert.deepEqual(changed.calls,['config:read']);
  changed.fresh.spam_action='timeout';
  assert.equal((await changed.monitor.onMessageSecurity(changed.message('after-owner-mode-change'))).action,'timeout');
});

test('durable scored detection and timeout intent precede the Discord mutation',async()=>{
  const f=fixture({cfg:{spam_action:'timeout'}});
  assert.equal((await f.trigger()).action,'timeout');
  assert.ok(f.calls.indexOf('journal:message_rate_detected')<f.calls.indexOf('timeout'));
  assert.ok(f.calls.indexOf('journal:message_rate_timeout_planned')<f.calls.indexOf('timeout'));
  assert.equal(f.calls.at(-1),'journal:message_rate_alert');
  assert.ok(f.calls.includes('roles:fetch'));assert.ok(f.calls.includes('member:fetch'));assert.ok(f.calls.includes('me:fetch'));
  assert.equal(f.events.find(event=>event.type==='message_rate_timeout_planned').details.score,60);
});

test('failed score, detection or intent persistence prevents timeout work',async()=>{
  for(const failEvent of ['message_rate_detected','message_rate_timeout_planned']) {
    const f=fixture({cfg:{spam_action:'timeout'},failEvent});
    await assert.rejects(f.trigger(),/Database unavailable/);assert.ok(!f.calls.includes('timeout'));
  }
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100},failEvent:'message_rate_score_updated'});
  await assert.rejects(f.trigger(),/Database unavailable/);assert.ok(!f.calls.includes('timeout'));
});

test('fresh disabled policy or a raised threshold overrides cached eligibility',async()=>{
  const disabled=fixture({cfg:{spam_action:'timeout'},fresh:{spam_enabled:0}});
  assert.equal((await disabled.trigger()).action,'disabled');assert.deepEqual(disabled.calls,['config:read']);
  const raised=fixture({cfg:{spam_action:'timeout'},fresh:{spam_threshold:10}});
  assert.equal((await raised.trigger()).action,'policy_changed');assert.deepEqual(raised.calls,['config:read']);
});

test('fresh staff, changed membership and hierarchy prohibit timeout',async()=>{
  for(const [change,expected] of [
    [f=>{f.member.permissions.has=permission=>permission==='ManageGuild';},'staff_exempt'],
    [f=>{f.member.joinedTimestamp++;},'membership_changed'],
    [f=>{f.member.roles.highest.comparePositionTo=()=>0;},'cannot_timeout'],
    [f=>{f.member.moderatable=false;},'cannot_timeout'],
    [f=>{f.me.permissions.has=()=>false;},'cannot_timeout'],
    [f=>{f.incoming.joinedTimestamp=null;},'membership_changed']
  ]) {
    const f=fixture({cfg:{spam_action:'timeout'}});change(f);
    assert.equal((await f.trigger()).action,expected);assert.ok(!f.calls.includes('timeout'));
    assert.ok(!f.calls.includes('journal:message_rate_timeout_planned'));
  }
});

test('stronger existing timeouts are preserved',async()=>{
  const f=fixture({cfg:{spam_action:'timeout'}});f.member.communicationDisabledUntilTimestamp=f.state.now+600_000;
  assert.equal((await f.trigger()).action,'existing_timeout_preserved');assert.ok(!f.calls.includes('timeout'));
});

test('duplicate messages, stale timestamps and cooldown cannot repeat enforcement',async()=>{
  const f=fixture({cfg:{spam_action:'timeout'}});
  await f.monitor.onMessageSecurity(f.message('one'));
  assert.equal((await f.monitor.onMessageSecurity(f.message('one'))).action,'duplicate');
  for(let index=0;index<3;index++)await f.monitor.onMessageSecurity(f.message(`more-${index}`));
  assert.equal((await f.monitor.onMessageSecurity(f.message('fifth'))).action,'timeout');
  assert.equal((await f.monitor.onMessageSecurity(f.message('sixth'))).action,'cooldown');
  assert.equal(f.calls.filter(call=>call==='timeout').length,1);
  assert.equal((await f.monitor.onMessageSecurity(f.message('old',{createdTimestamp:f.state.now-120_001}))).action,'stale_message');
});

test('an uncertain timeout result is retained for review and not automatically repeated',async()=>{
  const f=fixture({cfg:{spam_action:'timeout'}});f.member.timeout=async()=>{f.calls.push('timeout');throw new Error('Transport interrupted');};
  assert.equal((await f.trigger()).action,'timeout_needs_review');
  assert.equal((await f.monitor.onMessageSecurity(f.message('after-uncertain'))).action,'cooldown');
  assert.equal(f.calls.filter(call=>call==='timeout').length,1);assert.equal(f.calls.at(-1),'journal:message_rate_alert');
});

test('state has hard message and user bounds and expired entries are reclaimed',async()=>{
  const dedupe=fixture({limits:{maxMessages:1}});
  await dedupe.monitor.onMessageSecurity(dedupe.message('one'));
  assert.equal((await dedupe.monitor.onMessageSecurity(dedupe.message('two'))).action,'capacity');
  assert.equal(dedupe.monitor.stateSizes().messages,1);assert.equal(dedupe.logs.filter(row=>row[1]==='spam_dedupe_capacity').length,1);
  await dedupe.monitor.onMessageSecurity(dedupe.message('three'));
  assert.equal(dedupe.logs.filter(row=>row[1]==='spam_dedupe_capacity').length,1);
  const users=fixture({limits:{maxUsers:1}});assert.equal((await users.burst()).action,'logged');
  const other={...users.incoming,id:'another'};
  assert.equal((await users.monitor.onMessageSecurity(users.message('other',{author:{id:'another',bot:false},member:other}))).action,'capacity');
  assert.deepEqual(users.monitor.stateSizes(),{users:1,cooldowns:1,messages:6});
  users.state.now+=120_001;users.monitor.pruneSpamCounters();
  assert.deepEqual(users.monitor.stateSizes(),{users:0,cooldowns:0,messages:0});
});

test('missing permission data and privileged members are ineligible',()=>{
  assert.equal(eligibleForSpamEnforcement({id:'member',user:{bot:false}},'bot'),false);
  assert.equal(eligibleForSpamEnforcement({id:'member',user:{bot:false},permissions:{has:p=>p==='Administrator'}},'bot'),false);
  assert.equal(spamThresholdReached({count:1,threshold:0}),false);
});

test('member cache eviction during configuration preserves received evidence and fresh timeout checks',async()=>{
  let f,cachedMember,evict=false,reads=0;
  f=fixture({cfg:{spam_action:'timeout'},limits:{guildConfig:async()=>{if(evict)cachedMember=null;return f.cfg;}}});
  for(let index=0;index<4;index++)await f.monitor.onMessageSecurity(f.message(`early-${index}`));
  cachedMember=f.incoming;evict=true;const message=f.message('last');
  Object.defineProperty(message,'member',{get(){reads++;return cachedMember;}});
  assert.equal((await f.monitor.onMessageSecurity(message)).action,'timeout');assert.equal(cachedMember,null);assert.equal(reads,1);
  assert.equal(f.calls.filter(call=>call==='timeout').length,1);
});

test('a membership update during configuration cannot rebind the previous received message',async()=>{
  let f,rejoin=false;
  f=fixture({cfg:{spam_action:'timeout'},limits:{guildConfig:async()=>{
    if(rejoin){f.incoming.joinedTimestamp++;f.member.joinedTimestamp=f.incoming.joinedTimestamp;}return f.cfg;
  }}});
  for(let index=0;index<4;index++)await f.monitor.onMessageSecurity(f.message(`early-${index}`));
  rejoin=true;assert.equal((await f.monitor.onMessageSecurity(f.message('last'))).action,'membership_changed');
  assert.ok(!f.calls.includes('timeout'));assert.ok(!f.calls.includes('journal:message_rate_timeout_planned'));
});

test('slow repeated bursts decay and cannot accumulate an old score into punishment',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100}});
  assert.equal((await f.burst('first')).score,60);
  f.state.now+=31_000;const second=await f.burst('second');assert.equal(second.action,'score_updated');assert.ok(second.score<100);
  f.state.now+=31_000;const third=await f.burst('third');assert.equal(third.action,'score_updated');assert.ok(third.score<100);
  assert.ok(!f.calls.includes('timeout'));
});

test('replaying a scored burst never supplies the second burst',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100}});
  assert.equal((await f.burst('first')).score,60);
  for(let index=0;index<5;index++)assert.equal((await f.monitor.onMessageSecurity(f.message(`first-${index}`))).action,'duplicate');
  const result=await f.burst('second');assert.equal(result.action,'timeout');assert.equal(result.score,120);
  assert.equal(f.events.filter(event=>event.type==='message_rate_score_updated').length,1);
});

test('new membership resets prior message score',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100}});
  assert.equal((await f.burst('old-member')).score,60);
  f.state.now+=1000;f.incoming.joinedTimestamp=f.state.now;f.member.joinedTimestamp=f.state.now;
  const first=await f.burst('new-first');assert.equal(first.action,'score_updated');assert.equal(first.score,60);
  const second=await f.burst('new-second');assert.equal(second.action,'timeout');assert.equal(second.score,120);
});

test('policy changes reset existing score before new bursts can authorize timeout',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100}});
  assert.equal((await f.burst('old-policy')).score,60);
  f.cfg.spam_score_threshold=150;f.fresh.spam_score_threshold=150;
  assert.equal((await f.burst('new-first')).score,60);
  assert.equal((await f.burst('new-second')).action,'score_updated');
  const third=await f.burst('new-third');assert.equal(third.action,'timeout');assert.equal(third.score,180);
});

test('concurrent queued messages drain independent bursts and create one timeout',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100}});
  await Promise.all(Array.from({length:25},(_,index)=>f.monitor.onMessageSecurity(f.message(`queued-${index}`))));
  assert.equal(f.calls.filter(call=>call==='timeout').length,1);
  assert.equal(f.events.filter(event=>event.type==='message_rate_detected').length,1);
  assert.equal(f.events.filter(event=>event.type==='message_rate_score_updated').length,1);
});

test('slow authorization rechecks score decay before a timeout',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_score_threshold:100}});
  await f.burst('first');f.guild.roles.fetch=async()=>{f.calls.push('roles:fetch');f.state.now+=61_000;};
  const result=await f.burst('second');assert.equal(result.action,'score_decayed');assert.equal(result.score,0);
  assert.ok(!f.calls.includes('timeout'));assert.ok(!f.calls.includes('journal:message_rate_timeout_planned'));
  assert.equal(f.monitor.stateSizes().cooldowns,0);
});

test('an out-of-band policy revocation during member lookup prevents the timeout',async()=>{
  const f=fixture({cfg:{spam_action:'timeout'}});
  f.guild.roles.fetch=async()=>{f.calls.push('roles:fetch');f.fresh.spam_action='log';};
  assert.equal((await f.burst()).action,'policy_changed');assert.ok(!f.calls.includes('timeout'));
  assert.ok(!f.calls.includes('journal:message_rate_timeout_planned'));
});

test('failure to deliver an alert cannot repeat an already executed timeout',async()=>{
  const f=fixture({cfg:{spam_action:'timeout'},limits:{sendSecurityAlert:async()=>{throw new Error('Alert unavailable');}}});
  assert.equal((await f.burst()).action,'timeout');
  assert.ok(f.logs.some(row=>row[1]==='spam_alert_failed'));
  assert.equal((await f.monitor.onMessageSecurity(f.message('later'))).action,'cooldown');
  assert.equal(f.calls.filter(call=>call==='timeout').length,1);
});

test('a full partially decayed score can roll an old burst out using one bounded pending cohort',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_threshold:100,spam_score_threshold:600}});
  let result;
  for(let index=0;index<10;index++) {
    f.state.now+=1100;
    result=await f.burst(`aged-${index}`);
    assert.equal(result.action,'score_updated');
  }
  assert.equal(result.count,1000);assert.ok(result.score<600);
  f.state.now+=1100;
  result=await f.burst('replacement');
  assert.equal(result.action,'score_updated');assert.equal(result.count,1000);
  assert.ok(result.score<600);assert.ok(!f.calls.includes('timeout'));
  assert.equal(f.logs.filter(row=>row[1]==='spam_score_capacity').length,0);
});

test('qualified human spam queues exact scored channel IDs after timeout and outside the defense lock',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_delete_messages:1,spam_score_threshold:100},trackEffects:true});
  const first=[];
  for(let index=0;index<5;index++){
    const message=f.message(`cleanup-first-${index}`,{channelId:'523456789012345678'});first.push(message.id);
    await f.monitor.onMessageSecurity(message);
  }
  assert.equal(f.cleanups.length,0,'a single60pointburst cannot authorize cleanup under score100');
  const second=[];let result;
  for(let index=0;index<5;index++){
    const message=f.message(`cleanup-second-${index}`,{channelId:'623456789012345678'});second.push(message.id);
    result=await f.monitor.onMessageSecurity(message);
  }
  assert.equal(result.action,'timeout');assert.deepEqual(result.cleanup,{status:'queued',jobId:'test-job'});
  assert.equal(f.cleanups.length,1);const evidence=f.cleanups[0];
  assert.equal(evidence.actorId,'member');assert.equal(evidence.membershipMs,f.member.joinedTimestamp);assert.equal(evidence.accountType,'user');
  assert.equal(evidence.triggeredAt,f.state.now);assert.deepEqual(evidence.policy,{threshold:5,windowSeconds:8,scoreThreshold:100,scoreWindowSeconds:60});
  assert.deepEqual(evidence.bursts,[{messageIds:first},{messageIds:second}]);
  assert.deepEqual(evidence.messages,[...first.map(messageId=>({messageId,channelId:'523456789012345678'})),
    ...second.map(messageId=>({messageId,channelId:'623456789012345678'}))]);
  assert.ok(f.calls.indexOf('timeout')<f.calls.indexOf('cleanup'));assert.ok(f.calls.indexOf('cleanup')<f.calls.indexOf('alert'));
  assert.equal(Object.hasOwn(evidence,'content'),false);
  assert.equal((await f.monitor.onMessageSecurity(f.message('cleanup-second-4'))).action,'duplicate');assert.equal(f.cleanups.length,1);
});

test('cleanup is independently optional and invalid or missing channel identities never authorize deletion',async()=>{
  for(const cfg of [{spam_delete_messages:0},{}]){
    const f=fixture({cfg:{spam_action:'timeout',...cfg}});assert.equal((await f.trigger()).action,'timeout');assert.equal(f.cleanups.length,0);
  }
  for(const channelId of [undefined,null,'invalid-channel','[object Object]']){
    const f=fixture({cfg:{spam_action:'timeout',spam_delete_messages:1}});let result;
    for(let index=0;index<5;index++)result=await f.monitor.onMessageSecurity(f.message(`bad-channel-${index}`,{channelId}));
    assert.equal(result.action,'timeout');assert.equal(f.cleanups.length,0);
  }
  const fresh=fixture({cfg:{spam_delete_messages:1},fresh:{spam_delete_messages:0}});
  assert.equal((await fresh.trigger()).action,'logged');assert.equal(fresh.cleanups.length,0);
});

test('cleanup failures and notification failures cannot undo or duplicate an applied timeout',async()=>{
  const f=fixture({cfg:{spam_action:'timeout',spam_delete_messages:1},failCleanup:true,failAlert:true});
  const result=await f.trigger();assert.equal(result.action,'timeout');assert.equal(result.cleanup.status,'review');
  assert.equal(f.cleanups.length,1);assert.equal(f.alerts.length,1);assert.equal(f.calls.filter(value=>value==='timeout').length,1);
  assert.ok(f.logs.some(row=>row[1]==='spam_cleanup_enqueue_failed'));assert.ok(f.logs.some(row=>row[1]==='spam_alert_failed'));
  assert.equal((await f.monitor.onMessageSecurity(f.message('after-cleanup-failure'))).action,'cooldown');assert.equal(f.cleanups.length,1);
});

test('scored log mode can clean spam independently of timeout permissions while unsafe membership remains excluded',async()=>{
  const logged=fixture({cfg:{spam_action:'log',spam_delete_messages:1}});
  assert.equal((await logged.trigger()).action,'logged');assert.equal(logged.cleanups.length,1);assert.ok(!logged.calls.includes('timeout'));
  const unmoderatable=fixture({cfg:{spam_action:'timeout',spam_delete_messages:1}});unmoderatable.me.permissions.has=()=>false;
  assert.equal((await unmoderatable.trigger()).action,'cannot_timeout');assert.equal(unmoderatable.cleanups.length,1);
  for(const change of [f=>{f.member.joinedTimestamp++;},f=>{f.member.permissions.has=()=>true;}]){
    const f=fixture({cfg:{spam_action:'timeout',spam_delete_messages:1}});change(f);
    await f.trigger();assert.equal(f.cleanups.length,0);
  }
});

test('channel identity is captured before cache and configuration awaits can change it',async()=>{
  let f,changed=false;f=fixture({cfg:{spam_delete_messages:1},services:{guildConfig:async()=>{changed=true;return f.cfg;}}});
  await f.burst('channel-snapshot',4);changed=false;let reads=0;
  const message=f.message('channel-final');Object.defineProperty(message,'channelId',{get(){reads++;return changed?'623456789012345678':'523456789012345678';}});
  assert.equal((await f.monitor.onMessageSecurity(message)).action,'logged');assert.equal(reads,1);
  assert.equal(f.cleanups[0].messages.find(item=>item.messageId===message.id).channelId,'523456789012345678');
});
