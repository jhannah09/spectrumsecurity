import test from 'node:test';
import assert from 'node:assert/strict';
import {AuditLogEvent,PermissionFlagsBits} from 'discord.js';
import {createDeletionAuditMonitor} from '../src/discord/deletion-audit.js';
import {normalizeAuditEntry} from '../src/discord/defense-adapter.js';

const guildId='123456789012345678',selfId='223456789012345678',actorId='323456789012345678';
const targetId='423456789012345678',otherId='523456789012345678',auditId='623456789012345678';
const flush=()=>new Promise(resolve=>setImmediate(resolve));

function fixture(options={}) {
  const state={now:1_800_000_000_000,entries:[],lookups:[],readiness:0,handled:[],events:[],alerts:[],logs:[]};
  const timers=new Map();let timerId=0;
  const guild={id:guildId,client:{user:{id:selfId}}};
  const me={id:selfId,guild,permissions:{has:permission=>{
    assert.equal(permission,PermissionFlagsBits.ViewAuditLog);return options.permission!==false;
  }}};
  guild.members={fetchMe:async settings=>{
    assert.deepEqual(settings,{force:true});state.readiness++;return me;
  }};
  guild.fetchAuditLogs=async settings=>{
    assert.ok([AuditLogEvent.ChannelDelete,AuditLogEvent.RoleDelete].includes(settings.type));
    assert.equal(settings.limit,25);state.lookups.push({at:state.now,...settings});
    return {entries:new Map(state.entries.map(entry=>[entry.id,entry]))};
  };
  const monitor=createDeletionAuditMonitor({now:()=>state.now,
    setTimeout:(callback,delay)=>{const id=++timerId;timers.set(id,{at:state.now+delay,callback});return id;},
    clearTimeout:id=>timers.delete(id),
    handleAuditEntry:async(entry,current)=>{assert.equal(current,guild);state.handled.push(entry);},
    auditEvent:async(...args)=>state.events.push(args),
    sendSecurityAlert:async(...args)=>state.alerts.push(args),log:(...args)=>state.logs.push(args),
    ...options.services});
  function entry(patch={}) {
    return {id:auditId,action:AuditLogEvent.ChannelDelete,targetId,executorId:actorId,
      createdTimestamp:state.now,...patch};
  }
  const object=(id=targetId,currentGuild=guild)=>({id,guild:currentGuild,guildId:currentGuild.id});
  async function advance(ms) {
    const until=state.now+ms;
    while(true) {
      const next=[...timers.entries()].filter(([,timer])=>timer.at<=until).sort((a,b)=>a[1].at-b[1].at)[0];
      if(!next)break;
      state.now=next[1].at;timers.delete(next[0]);next[1].callback();await flush();
    }
    state.now=until;await flush();
  }
  async function exhaust(pending) {await flush();await advance(750);await advance(1250);return pending;}
  return {state,guild,me,monitor,timers,entry,object,advance,exhaust};
}

test('channel deletion uses a fresh permission read and forwards only the exact original audit entry',async()=>{
  const f=fixture(),wrong=f.entry({id:otherId,targetId:otherId}),exact=f.entry();
  f.state.entries=[wrong,exact];const object=f.object(),pending=f.monitor.onChannelDelete(object);
  object.id=otherId;
  assert.deepEqual(await pending,{action:'correlated',auditId});
  assert.equal(f.state.readiness,1);assert.equal(f.state.lookups.length,1);
  assert.equal(f.state.lookups[0].type,AuditLogEvent.ChannelDelete);
  assert.equal(f.state.handled.length,1);assert.equal(f.state.handled[0],exact);
  const normalized=normalizeAuditEntry(f.state.handled[0],f.guild,selfId,f.state.now);
  assert.equal(normalized.id,`audit:${auditId}`);assert.equal(normalized.actorId,actorId);
  assert.equal(normalized.targetId,targetId);assert.equal(normalized.kind,'channel_delete');
  assert.equal(f.state.events.length,0);assert.equal(f.state.alerts.length,0);
});

test('role deletion fetches the exact RoleDelete action and cannot use a channel deletion',async()=>{
  const f=fixture();f.state.entries=[f.entry({id:otherId}),f.entry({action:AuditLogEvent.RoleDelete})];
  assert.equal((await f.monitor.onRoleDelete(f.object())).action,'correlated');
  assert.equal(f.state.lookups[0].type,AuditLogEvent.RoleDelete);
  assert.equal(f.state.handled[0].action,AuditLogEvent.RoleDelete);
});

test('wrong targets, actions, stale times, missing immutable IDs and foreign metadata never attribute a deletion',async()=>{
  const cases=[
    {targetId:otherId},{action:AuditLogEvent.RoleDelete},{createdTimestamp:1_800_000_000_000-15_001},
    {createdTimestamp:1_800_000_000_000+5001},{createdTimestamp:NaN},{id:'bad'},
    {targetId:undefined,target:{id:targetId}},
    {guildId:otherId},{guild:{id:otherId}},{target:{id:otherId}},
    {target:{id:targetId,guildId:otherId}},{target:{id:targetId,guild:{id:otherId}}}
  ];
  for(const patch of cases) {
    const f=fixture();f.state.entries=[f.entry(patch)];
    const result=await f.exhaust(f.monitor.onChannelDelete(f.object()));
    assert.equal(result.action,'degraded',JSON.stringify(patch));assert.equal(f.state.handled.length,0);
    assert.equal(f.state.lookups.length,3);assert.equal(f.state.events.length,1);assert.equal(f.state.alerts.length,1);
  }
});

test('a missing or inconsistent executor is never inferred from another audit entry or object',async()=>{
  for(const patch of [{executorId:null},{executorId:undefined,executor:{id:actorId}},
    {executorId:'bad'},{executorId:actorId,executor:{id:otherId}}]) {
    const f=fixture();f.state.entries=[f.entry({id:otherId,targetId:otherId}),f.entry(patch)];
    const result=await f.exhaust(f.monitor.onChannelDelete(f.object()));
    assert.equal(result.action,'degraded');assert.equal(result.code,'missing_executor');
    assert.equal(f.state.handled.length,0);assert.equal(f.state.events[0][1],null);
  }
});

test('delayed audit propagation uses exactly three bounded attempts at zero, 750 and 2000 milliseconds',async()=>{
  const f=fixture(),started=f.state.now,pending=f.monitor.onChannelDelete(f.object());
  await flush();assert.equal(f.state.lookups.length,1);assert.equal(f.timers.size,1);
  await f.advance(749);assert.equal(f.state.lookups.length,1);
  await f.advance(1);assert.equal(f.state.lookups.length,2);
  f.state.entries=[f.entry({createdTimestamp:started})];
  await f.advance(1249);assert.equal(f.state.lookups.length,2);
  await f.advance(1);assert.equal((await pending).action,'correlated');
  assert.deepEqual(f.state.lookups.map(row=>row.at-started),[0,750,2000]);
  assert.equal(f.state.readiness,3);assert.equal(f.timers.size,0);assert.equal(f.state.events.length,0);
  await f.advance(60_000);assert.equal(f.state.lookups.length,3);
});

test('exhausted lookup warns durably and alerts without generating an anonymous duplicate defense signal',async()=>{
  const f=fixture(),result=await f.exhaust(f.monitor.onChannelDelete(f.object()));
  assert.deepEqual(result,{action:'degraded',code:'audit_entry_missing'});
  assert.equal(f.state.handled.length,0);assert.equal(f.state.events.length,1);
  assert.equal(f.state.events[0][0],guildId);assert.equal(f.state.events[0][1],null);
  assert.equal(f.state.events[0][2],'deletion_audit_degraded');
  assert.equal(f.state.events[0][3].targetId,targetId);assert.equal(f.state.events[0][3].attempts,3);
  assert.equal(f.state.alerts[0][0],f.guild);assert.equal(f.state.alerts[0][1],'antinuke');
  assert.match(f.state.alerts[0][2],/could not be safely attributed/);
  assert.ok(f.state.logs.some(row=>row[0]==='warn'&&row[1]==='deletion_audit_degraded'));
});

test('missing fresh ViewAuditLog permission stops lookup and explicitly records degraded readiness',async()=>{
  const f=fixture({permission:false});f.state.entries=[f.entry()];
  assert.deepEqual(await f.monitor.onChannelDelete(f.object()),{action:'degraded',code:'missing_view_audit_log'});
  assert.equal(f.state.readiness,1);assert.equal(f.state.lookups.length,0);assert.equal(f.state.handled.length,0);
  assert.equal(f.state.events[0][3].code,'missing_view_audit_log');assert.equal(f.state.alerts.length,1);
});

test('fresh bot identity, guild membership and permissions are checked on every retry',async()=>{
  for(const mutate of [f=>{f.me.id=otherId;},f=>{f.me.guild={id:otherId};},
    f=>{f.me.permissions.has=()=>false;}]) {
    const f=fixture(),pending=f.monitor.onChannelDelete(f.object());await flush();
    mutate(f);await f.advance(750);
    assert.equal((await pending).code,'missing_view_audit_log');assert.equal(f.state.lookups.length,1);
    assert.equal(f.state.readiness,2);assert.equal(f.state.handled.length,0);
  }
});

test('transient audit transport failures are bounded, warn once and may recover on a later exact result',async()=>{
  const f=fixture(),started=f.state.now;let attempts=0;
  f.guild.fetchAuditLogs=async settings=>{
    f.state.lookups.push(settings);if(++attempts<3)throw new Error('Discord audit transport unavailable');
    return {entries:new Map([[auditId,f.entry({createdTimestamp:started})]])};
  };
  assert.equal((await f.exhaust(f.monitor.onChannelDelete(f.object()))).action,'correlated');
  assert.equal(attempts,3);assert.equal(f.state.events.length,1);assert.equal(f.state.alerts.length,1);
  assert.equal(f.state.events[0][3].code,'audit_lookup_failed');
});

test('failed permission requests and malformed audit responses remain bounded and never attribute an executor',async()=>{
  for(const corrupt of [f=>{f.guild.members.fetchMe=async()=>{throw new Error('Member fetch unavailable');};},
    f=>{f.guild.fetchAuditLogs=async()=>({entries:null});}]) {
    const f=fixture();corrupt(f);
    assert.equal((await f.exhaust(f.monitor.onChannelDelete(f.object()))).code,'audit_lookup_failed');
    assert.equal(f.state.handled.length,0);assert.equal(f.state.events.length,1);
    assert.equal(f.monitor.stateSizes().pending,0);assert.equal(f.timers.size,0);
  }
});

test('journal and alert failures are contained and visible without retrying an uncertain defense response',async()=>{
  const f=fixture({services:{handleAuditEntry:async()=>{throw new Error('Defense result uncertain');},
    auditEvent:async()=>{throw new Error('Journal unavailable');},
    sendSecurityAlert:async()=>{throw new Error('Alert unavailable');}}});
  f.state.entries=[f.entry()];
  assert.equal((await f.monitor.onChannelDelete(f.object())).code,'defense_response_failed');
  assert.equal(f.state.lookups.length,1);assert.equal(f.timers.size,0);
  assert.equal(f.state.logs.filter(row=>row[1]==='deletion_audit_warning_failed').length,2);
  await f.advance(60_000);assert.equal(f.state.lookups.length,1);
});

test('duplicate deleted-object deliveries share pending and completed dedupe without replacing the audit ID',async()=>{
  const f=fixture();let release;const gate=new Promise(resolve=>{release=resolve;});
  f.guild.members.fetchMe=async()=>{await gate;return f.me;};f.state.entries=[f.entry()];
  const pending=f.monitor.onChannelDelete(f.object());
  assert.equal((await f.monitor.onChannelDelete(f.object())).action,'duplicate');
  release();assert.deepEqual(await pending,{action:'correlated',auditId});
  assert.equal((await f.monitor.onChannelDelete(f.object())).action,'duplicate');
  assert.equal(f.state.lookups.length,1);assert.equal(f.state.handled.length,1);
});

test('twenty rapid exact-target deletions coalesce into a single first audit poll',async()=>{
  const f=fixture();let release;const gate=new Promise(resolve=>{release=resolve;});
  f.guild.members.fetchMe=async()=>{await gate;return f.me;};
  const entries=Array.from({length:20},(_,index)=>f.entry({id:String(BigInt(auditId)+BigInt(index)),
    targetId:String(BigInt(targetId)+BigInt(index))}));
  f.state.entries=entries;
  const results=entries.map(entry=>f.monitor.onChannelDelete(f.object(entry.targetId)));
  release();assert.ok((await Promise.all(results)).every(result=>result.action==='correlated'));
  assert.equal(f.state.lookups.length,1);assert.equal(f.state.handled.length,20);assert.equal(f.timers.size,0);
});

test('an unavailable deletion wave shares three audit polls and one bounded retry timer',async()=>{
  const f=fixture(),pending=Array.from({length:20},(_,index)=>
    f.monitor.onChannelDelete(f.object(String(BigInt(targetId)+BigInt(index)))));
  await flush();assert.equal(f.state.lookups.length,1);assert.equal(f.timers.size,1);
  await f.advance(750);assert.equal(f.state.lookups.length,2);assert.equal(f.timers.size,1);
  await f.advance(1250);assert.ok((await Promise.all(pending)).every(result=>result.action==='degraded'));
  assert.equal(f.state.lookups.length,3);assert.equal(f.timers.size,0);
  assert.equal(f.state.events.length,1);assert.equal(f.state.alerts.length,1);
});

test('channel and role polls serialize within a guild while a global active limit bounds other guilds',async()=>{
  const handled=[],f=fixture({services:{maxActive:2,handleAuditEntry:async(entry,guild)=>handled.push({entry,guild})}}),
    releases=[],inside=new Map();let concurrent=0,peak=0;
  function instrument(guild) {
    guild.members={fetchMe:async()=>({id:selfId,guild,permissions:{has:()=>true}})};
    guild.fetchAuditLogs=async settings=>{
      assert.equal(inside.get(guild.id)||0,0);inside.set(guild.id,1);concurrent++;peak=Math.max(peak,concurrent);
      await new Promise(resolve=>releases.push(resolve));concurrent--;inside.set(guild.id,0);
      return {entries:new Map([[auditId,{...f.entry(),action:settings.type}]])};
    };return guild;
  }
  instrument(f.guild);const other=instrument({id:otherId,client:f.guild.client});
  const third=instrument({id:'723456789012345678',client:f.guild.client});
  const jobs=[f.monitor.onChannelDelete(f.object()),f.monitor.onRoleDelete(f.object()),
    f.monitor.onChannelDelete(f.object(targetId,other)),f.monitor.onChannelDelete(f.object(targetId,third))];
  await flush();assert.equal(concurrent,2);assert.equal(releases.length,2);
  while(f.monitor.stateSizes().pending) {
    for(const release of releases.splice(0))release();await flush();
  }
  assert.ok((await Promise.all(jobs)).every(result=>result.action==='correlated'));
  assert.equal(peak,2);assert.equal(concurrent,0);assert.equal(handled.length,4);
});

test('pending, per-guild and retained-deletion capacities reject overflow and coalesce warnings',async()=>{
  for(const limits of [{maxPending:2},{maxGuildPending:2},{maxDeletedIds:2}]) {
    const f=fixture({services:limits});let release;const gate=new Promise(resolve=>{release=resolve;});
    f.guild.members.fetchMe=async()=>{await gate;return f.me;};
    const pending=[f.monitor.onChannelDelete(f.object()),f.monitor.onChannelDelete(f.object(otherId))];
    for(let index=0;index<20;index++)assert.equal((await f.monitor.onChannelDelete(
      f.object(String(BigInt(otherId)+BigInt(index+1))))).action,'capacity');
    await flush();assert.equal(f.monitor.stateSizes().pending,2);assert.equal(f.monitor.stateSizes().deletedIds,2);
    assert.equal(f.state.events.length,1);assert.equal(f.state.alerts.length,1);
    f.monitor.stop();release();await Promise.all(pending);await flush();
  }
});

test('the retained-deletion cap also bounds completed objects and prunes after the retention window',async()=>{
  const f=fixture({services:{maxDeletedIds:1}});f.state.entries=[f.entry()];
  assert.equal((await f.monitor.onChannelDelete(f.object())).action,'correlated');
  assert.equal((await f.monitor.onChannelDelete(f.object(otherId))).action,'capacity');
  await f.advance(120_001);f.state.entries=[f.entry({targetId:otherId})];
  assert.equal((await f.monitor.onChannelDelete(f.object(otherId))).action,'correlated');
  assert.equal(f.monitor.stateSizes().deletedIds,1);
});

test('stop cancels pending timers and prevents late in-flight lookups from dispatching defense',async()=>{
  const timed=fixture(),pending=timed.monitor.onChannelDelete(timed.object());await flush();
  assert.equal(timed.timers.size,1);timed.monitor.stop();
  assert.equal((await pending).action,'stopped');assert.equal(timed.timers.size,0);
  await timed.advance(5000);assert.equal(timed.state.lookups.length,1);
  assert.equal((await timed.monitor.onChannelDelete(timed.object(otherId))).action,'stopped');
  const flight=fixture();let release;const gate=new Promise(resolve=>{release=resolve;});
  flight.guild.fetchAuditLogs=async()=>{await gate;return {entries:new Map([[auditId,flight.entry()]])};};
  const inFlight=flight.monitor.onChannelDelete(flight.object());await flush();flight.monitor.stop();
  assert.equal((await inFlight).action,'stopped');release();await flush();
  assert.equal(flight.state.handled.length,0);assert.equal(flight.monitor.stateSizes().pending,0);
});

test('non-guild, malformed and foreign object inputs are ignored without work',async()=>{
  const f=fixture();
  for(const object of [null,{id:targetId},f.object('invalid'),{...f.object(),guildId:otherId},
    {id:targetId,guild:{id:'invalid'}}])assert.equal((await f.monitor.onChannelDelete(object)).action,'ignored');
  assert.equal(f.state.readiness,0);assert.equal(f.state.lookups.length,0);assert.equal(f.state.events.length,0);
});

test('at most the requested twenty-five audit entries are examined',async()=>{
  const f=fixture();f.state.entries=[...Array.from({length:25},(_,index)=>f.entry({
    id:String(BigInt(auditId)+BigInt(index+1)),targetId:String(BigInt(otherId)+BigInt(index))})),f.entry()];
  assert.equal((await f.exhaust(f.monitor.onChannelDelete(f.object()))).action,'degraded');
  assert.equal(f.state.handled.length,0);assert.equal(f.state.lookups.length,3);
});

test('invalid queue bounds are rejected at construction',()=>{
  for(const key of ['maxActive','maxPending','maxGuildPending','maxDeletedIds','maxNotices'])
    for(const value of [0,-1,1.5,NaN,Infinity,'2'])assert.throws(()=>createDeletionAuditMonitor({[key]:value}),RangeError);
});
