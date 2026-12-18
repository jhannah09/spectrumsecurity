import test from 'node:test';
import assert from 'node:assert/strict';
import {AuditLogEvent,Client,Guild,GuildAuditLogsEntry} from 'discord.js';
import {createModerationEventLogs,MODERATION_LOG_LIMITS} from '../src/alerts/moderation-events.js';

const guildId='123456789012345678',ownerId='223456789012345678',actorId='323456789012345678',targetId='423456789012345678';
const now=1_800_000_000_000,other='523456789012345678';
const snowflake=(at,serial=0)=>(((BigInt(at)-1420070400000n)<<22n)|BigInt(serial)).toString();
function fixture(options={}) {
  const calls=[],warnings=[],state={now,serial:0,send:null};
  const guild={id:guildId};
  const monitor=createModerationEventLogs({now:()=>state.now,
    log:(...args)=>warnings.push(args),
    sendSecurityAlert:async(...args)=>{calls.push(args);return state.send?state.send(...args):{queued:true};},...options});
  const entry=(action=AuditLogEvent.MemberBanAdd,patch={})=>({id:snowflake(state.now,++state.serial),action,
    createdTimestamp:state.now,executorId:actorId,targetId,...patch});
  return {monitor,state,calls,warnings,guild,entry};
}

test('confirmed bans and unbans reach their own channels and the moderation category',async()=>{
  for(const [action,event,category,label] of [[AuditLogEvent.MemberBanAdd,'ban','ban','Member banned'],
    [AuditLogEvent.MemberBanRemove,'unban','unban','Member unbanned']]) {
    const f=fixture(),item=f.entry(action),result=await f.monitor.onAuditEntry(item,f.guild);
    assert.equal(result.action,'queued');assert.equal(result.event,event);assert.equal(result.queued,2);
    assert.deepEqual(f.calls.map(call=>call[1]),[category,'moderation']);
    for(const [guild,,content] of f.calls) {
      assert.equal(guild,f.guild);assert.match(content,new RegExp(label));assert.ok(content.includes(`Target ID: ${targetId}`));
      assert.ok(content.includes(`Executor ID: ${actorId}`));assert.ok(content.includes(item.id));
      assert.doesNotMatch(content,/<@|@everyone|@here/);
    }
  }
});

test('kicks and timeout changes are moderation records rather than inferred detections',async()=>{
  const f=fixture(),cases=[f.entry(AuditLogEvent.MemberKick),
    f.entry(AuditLogEvent.MemberUpdate,{changes:[{key:'communication_disabled_until',old:null,new:new Date(now+300_000).toISOString()}]}),
    f.entry(AuditLogEvent.MemberUpdate,{changes:[{key:'communication_disabled_until',old:new Date(now+300_000).toISOString(),new:null}]})];
  for(const item of cases)assert.equal((await f.monitor.onAuditEntry(item,f.guild)).action,'queued');
  assert.deepEqual(f.calls.map(call=>call[1]),['moderation','moderation','moderation']);
  assert.match(f.calls[1][2],/timeout updated/);assert.match(f.calls[2][2],/timeout removed/);
});

test('ordinary member edits and malformed or unchanged timeout fields do not create logs',async()=>{
  const f=fixture();
  for(const changes of [undefined,[],[{key:'nick',old:'old',new:'new'}],
    [{key:'communication_disabled_until',old:null,new:null}],
    [{key:'communication_disabled_until',old:'not a timestamp',new:null}],
    [{key:'communication_disabled_until',old:null,new:'not a timestamp'}],
    [{key:'communication_disabled_until',old:null,new:new Date(now).toISOString()},
      {key:'communication_disabled_until',old:new Date(now).toISOString(),new:null}]])
    assert.equal((await f.monitor.onAuditEntry(f.entry(AuditLogEvent.MemberUpdate,{changes}),f.guild)).action,'ignored');
  for(const action of [AuditLogEvent.ChannelDelete,AuditLogEvent.RoleDelete,AuditLogEvent.MemberRoleUpdate,AuditLogEvent.GuildUpdate])
    assert.equal((await f.monitor.onAuditEntry(f.entry(action),f.guild)).action,'ignored');
  assert.deepEqual(f.calls,[]);
});

test('missing executor remains explicitly unavailable and no cached unrelated account is substituted',async()=>{
  const f=fixture(),result=await f.monitor.onAuditEntry(f.entry(AuditLogEvent.MemberBanAdd,{executorId:null}),f.guild);
  assert.equal(result.action,'queued');assert.match(f.calls[0][2],/unavailable; no executor inferred/);
});

test('concurrent duplicate deliveries reserve once before either destination is awaited',async()=>{
  const f=fixture(),item=f.entry(),results=await Promise.all(Array.from({length:30},()=>f.monitor.onAuditEntry(item,f.guild)));
  assert.equal(results.filter(row=>row.action==='queued').length,1);assert.equal(results.filter(row=>row.action==='duplicate').length,29);
  assert.equal(f.calls.length,2);assert.equal(f.monitor.stateSizes().entries,1);
});

test('event identity, guild provenance, target and executor conflicts are rejected',async()=>{
  const f=fixture();
  for(const patch of [{id:'invalid'},{targetId:'invalid'},{executorId:'invalid'},{guildId:other},{guild:{id:other}},
    {executor:{id:other}},{target:{id:other}},{target:{id:targetId,guildId:other}},{target:{id:targetId,guild:{id:other}}},
    {createdTimestamp:now+1},{id:'9999999999999999999999'}])
    assert.equal((await f.monitor.onAuditEntry(f.entry(AuditLogEvent.MemberBanAdd,patch),f.guild)).action,'ignored');
  assert.deepEqual(f.calls,[]);
});

test('stale, future and spoofed timestamp events cannot enter the log dedupe or queue',async()=>{
  const f=fixture();
  for(const at of [now-MODERATION_LOG_LIMITS.retentionMs,now-MODERATION_LOG_LIMITS.retentionMs-1,now+5001]) {
    const item=f.entry(AuditLogEvent.MemberBanAdd,{id:snowflake(at),createdTimestamp:at});
    assert.equal((await f.monitor.onAuditEntry(item,f.guild)).action,'ignored');
  }
  assert.equal(f.monitor.stateSizes().entries,0);assert.deepEqual(f.calls,[]);
});

test('a tolerated future audit remains deduplicated until it becomes stale',async()=>{
  const f=fixture(),at=now+5000,item=f.entry(AuditLogEvent.MemberBanAdd,{id:snowflake(at),createdTimestamp:at});
  assert.equal((await f.monitor.onAuditEntry(item,f.guild)).action,'queued');
  f.state.now=now+MODERATION_LOG_LIMITS.retentionMs;
  assert.equal((await f.monitor.onAuditEntry(item,f.guild)).action,'duplicate');
  f.state.now=at+MODERATION_LOG_LIMITS.retentionMs;f.monitor.prune();
  assert.equal((await f.monitor.onAuditEntry(item,f.guild)).action,'ignored');assert.equal(f.calls.length,2);
});

test('bounded dedupe capacity drops new work without evicting live proof or flooding warnings',async()=>{
  const f=fixture({maxEntries:1}),first=f.entry();await f.monitor.onAuditEntry(first,f.guild);
  for(let index=0;index<20;index++)assert.equal((await f.monitor.onAuditEntry(f.entry(),f.guild)).action,'capacity');
  assert.equal((await f.monitor.onAuditEntry(first,f.guild)).action,'duplicate');
  assert.equal(f.monitor.stateSizes().entries,1);assert.equal(f.warnings.length,1);assert.equal(f.calls.length,2);
  f.state.now+=MODERATION_LOG_LIMITS.retentionMs+1;f.monitor.prune();
  assert.equal((await f.monitor.onAuditEntry(f.entry(),f.guild)).action,'queued');
});

test('destination failures are isolated and never reject an audit handler',async()=>{
  const f=fixture();f.state.send=async(guild,category)=>{if(category==='ban')throw new Error('Discord unavailable');return {queued:true};};
  const item=f.entry(),result=await f.monitor.onAuditEntry(item,f.guild);
  assert.equal(result.action,'partial');assert.equal(result.failed,1);assert.equal(result.queued,1);
  assert.equal((await f.monitor.onAuditEntry(item,f.guild)).action,'duplicate');assert.equal(f.warnings.length,1);
  const g=fixture();g.state.send=async()=>({queued:false,dropped:true});
  const dropped=await g.monitor.onAuditEntry(g.entry(),g.guild);assert.equal(dropped.action,'dropped');assert.equal(dropped.dropped,2);
});

test('only metadata is emitted; reasons, display names, message content and secrets are never read',async()=>{
  const f=fixture(),item=f.entry();
  for(const field of ['reason','content'])Object.defineProperty(item,field,{get(){throw new Error('Sensitive field was read');}});
  item.executor={id:actorId};item.target={id:targetId};
  for(const object of [item.executor,item.target])Object.defineProperty(object,'username',{get(){throw new Error('Display name was read');}});
  assert.equal((await f.monitor.onAuditEntry(item,f.guild)).action,'queued');assert.equal(f.warnings.length,0);
});

test('errors are redacted and bounded even when notification enqueue fails',async()=>{
  const original=process.env.DISCORD_TOKEN;process.env.DISCORD_TOKEN='private-moderation-fixture-token';
  try {
    const f=fixture();f.state.send=async()=>{throw new Error('private-moderation-fixture-token '+'X'.repeat(2000));};
    const result=await f.monitor.onAuditEntry(f.entry(),f.guild);assert.equal(result.action,'failed');
    assert.equal(f.warnings.length,2);
    for(const warning of f.warnings){assert.doesNotMatch(warning[2].error,/private-moderation-fixture-token/);assert.ok(warning[2].error.length<=200);}
  } finally {if(original===undefined)delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=original;}
});

test('actual SDK audit entries with uncached executors and targets log their immutable IDs',async()=>{
  const f=fixture(),client=new Client({intents:[]});
  try {
    const guild=new Guild(client,{id:guildId,name:'Local moderation model',owner_id:ownerId,roles:[],features:[],emojis:[],stickers:[]});
    const item=new GuildAuditLogsEntry(guild,{id:snowflake(now),action_type:AuditLogEvent.MemberBanRemove,user_id:actorId,target_id:targetId,changes:[]});
    assert.equal(item.executorId,actorId);assert.equal(item.targetId,targetId);
    assert.equal((await f.monitor.onAuditEntry(item,guild)).action,'queued');
    assert.deepEqual(f.calls.map(call=>call[1]),['unban','moderation']);
  } finally {client.destroy();}
});

test('shutdown clears state and rejects further work, and invalid bounds are rejected',async()=>{
  const f=fixture();await f.monitor.onAuditEntry(f.entry(),f.guild);f.monitor.stop();
  assert.deepEqual(f.monitor.stateSizes(),{entries:0,stopped:true});
  assert.equal((await f.monitor.onAuditEntry(f.entry(),f.guild)).action,'stopped');
  for(const options of [{maxEntries:0},{maxEntries:100001},{maxEntries:1.5},{retentionMs:0},{retentionMs:Infinity}])
    assert.throws(()=>createModerationEventLogs(options),/bounds/);
});
