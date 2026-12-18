import {test} from 'node:test';
import assert from 'node:assert/strict';
import {ALERT_CATEGORIES,routeTargets} from '../src/alerts/routing.js';

test('antinuke is an allowable route and all-channel route receives antinuke notices',()=>{
  assert.ok(ALERT_CATEGORIES.includes('antinuke'));
  const targets=routeTargets([
    {category:'all',channel_id:'1'},
    {category:'antinuke',channel_id:'2'},
    {category:'raid',channel_id:'3'},
    {category:'antinuke',channel_id:'1'}
  ],'antinuke');
  assert.deepEqual(targets,['1','2']);
});

import {ChannelType,PermissionFlagsBits as P} from 'discord.js';
import {autoCreateLogChannels,DEFAULT_LOG_CHANNELS,privateManagedLog} from '../src/alerts/auto-channels.js';
const gid='123456789012345678',owner='223456789012345678',bot='323456789012345678';
function fixture() {
  const state={plans:new Map(),managed:[],routes:[],events:[],channels:new Map(),creates:[],canManage:true,createError:null,failPlan:false,locked:false};
  const me={id:bot,guild:{id:gid},permissions:{has:permission=>permission===P.ManageChannels?state.canManage:true}};
  const everyone={id:gid};let serial=0,before;
  const guild={id:gid,ownerId:owner,client:{user:{id:bot},token:'private-log-token'},fetch:async()=>guild,
    roles:{everyone,fetch:async()=>{}},members:{fetchMe:async()=>me},channels:{
      fetch:async(id,options)=>{assert.deepEqual(options,{force:true});return state.channels.get(id)||null;},
      create:async options=>{
        assert.equal(state.locked,false,'Discord calls must stay outside the defense lock');
        const match=/^Spectrum Security log setup ([0-9a-f-]{36}) ([a-z_]+)$/.exec(options.reason);assert.ok(match);
        const planned=state.plans.get(match[2]);assert.equal(planned.id,match[1]);assert.equal(planned.status,'running');
        assert.ok(state.events.some(row=>row.type==='log_channel_planned'&&row.details.planId===planned.id));
        state.creates.push(options);const id=String(423456789012345678n+BigInt(++serial));
        const cache=new Map(options.permissionOverwrites.map(item=>[item.id,{...item,
          allow:{bitfield:(item.allow||[]).reduce((bits,value)=>bits|value,0n)},
          deny:{bitfield:(item.deny||[]).reduce((bits,value)=>bits|value,0n)}}]));
        const channel={id,guildId:gid,type:options.type,parentId:options.parent||null,permissionOverwrites:{cache},
          permissionsFor:target=>({has:()=>target.id===everyone.id?false:true})};
        state.channels.set(id,channel);if(state.createError)throw state.createError;return channel;
      }} };
  const db={beginTransaction:async()=>{before={plans:new Map([...state.plans].map(([k,v])=>[k,structuredClone(v)])),managed:structuredClone(state.managed),events:structuredClone(state.events)};},
    commit:async()=>{before=null;},rollback:async()=>{if(before)Object.assign(state,before);before=null;},
    execute:async(sql,args)=>{
      if(sql.startsWith('SELECT category,channel_id,parent_id'))return [structuredClone(state.managed)];
      if(sql.startsWith('SELECT * FROM guild_log_channel_plans'))return [[state.plans.get(args[1])].filter(Boolean).map(row=>structuredClone(row))];
      if(sql.includes('INSERT INTO guild_log_channel_plans')) {
        if(state.failPlan)throw new Error('Database unavailable before plan');
        state.plans.set(args[1],{guild_id:args[0],category:args[1],id:args[2],owner_id:args[3],status:args[4],channel_id:args[5],parent_id:args[6],created_ms:args[7],updated_ms:args[8]});return [{affectedRows:1}];
      }
      if(sql.startsWith("UPDATE guild_log_channel_plans SET status='running'")) {
        const row=state.plans.get(args[2]);if(!row||row.id!==args[3]||row.status!=='planned')return [{affectedRows:0}];
        row.status='running';row.updated_ms=args[0];return [{affectedRows:1}];
      }
      if(sql.startsWith("UPDATE guild_log_channel_plans SET status='applied'")) {
        const row=state.plans.get(args[4]);if(!row||row.id!==args[5]||row.status!=='running')return [{affectedRows:0}];
        row.status='applied';row.channel_id=args[0];row.parent_id=args[1];row.updated_ms=args[2];return [{affectedRows:1}];
      }
      if(sql.startsWith("UPDATE guild_log_channel_plans SET status='review'")) {
        const row=state.plans.get(args[4]);if(row?.status==='running'){row.status='review';row.channel_id=args[0];row.last_error=args[1];}return [{affectedRows:1}];
      }
      if(sql.includes('INSERT INTO guild_log_channels')) {
        const row={guild_id:args[0],category:args[1],channel_id:args[2],parent_id:args[3]};
        state.managed=state.managed.filter(item=>item.category!==row.category);state.managed.push(row);return [{affectedRows:1}];
      }
      if(sql.startsWith('INSERT INTO security_events')) {state.events.push({type:args[2],details:JSON.parse(args[3])});return [{affectedRows:1}];}
      throw new Error('Unexpected SQL '+sql);
    }};
  const services={getPool:()=>db,withGuildLock:async(id,fn)=>{
    assert.equal(id,gid);assert.equal(state.locked,false);state.locked=true;try{return await fn(db);}finally{state.locked=false;}
  },listAlertRoutes:async()=>structuredClone(state.routes),addAlertRoute:async(guildId,category,channelId)=>{
    assert.equal(guildId,gid);
    if(state.routes.some(row=>row.category===category&&row.channel_id===channelId))return 'exists';
    state.routes.push({category,channel_id:channelId});return 'added';
  },log:()=>{}};
  return {state,guild,db,services,me,run:()=>autoCreateLogChannels(guild,owner,services)};
}

test('all requested categories have distinct private channel defaults and exact routes',async()=>{
  const f=fixture(),result=await f.run();assert.deepEqual(result.errors,[]);assert.equal(result.created.length,10);
  assert.equal(f.state.creates.length,11);assert.equal(f.state.plans.size,11);assert.equal(f.state.managed.length,10);
  for(const category of ['moderation','join','ban','quarantine','unban','detection']) {
    assert.ok(DEFAULT_LOG_CHANNELS.some(row=>row.category===category));assert.ok(f.state.routes.some(row=>row.category===category));
  }
  for(const channel of f.state.channels.values())assert.equal(privateManagedLog(channel,f.guild,bot,{parent:channel.type===ChannelType.GuildCategory}),true);
});

test('repeated and concurrent setup reuse durable IDs instead of duplicate channel creation',async()=>{
  const f=fixture();const [first,second]=await Promise.all([f.run(),f.run()]);
  assert.equal(first.created.length,10);assert.equal(second.reused.length,10);assert.equal(f.state.creates.length,11);
  await f.run();assert.equal(f.state.creates.length,11);assert.equal(f.state.routes.length,10);
});

test('an uncertain create remains review and is never recreated or adopted by matching name',async()=>{
  const f=fixture();f.state.createError=Object.assign(new Error('Response was lost'),{code:'ECONNRESET'});
  const first=await f.run();assert.equal(first.errors.length,1);assert.equal(f.state.plans.get('__parent').status,'review');
  assert.equal(f.state.channels.size,1);const second=await f.run();assert.match(second.errors[0],/review/);
  assert.equal(f.state.creates.length,1);assert.equal(f.state.managed.length,0);
});

test('database plan failure prevents all Discord channel creation',async()=>{
  const f=fixture();f.state.failPlan=true;assert.equal((await f.run()).errors.length,1);assert.equal(f.state.creates.length,0);
});

test('actual current owner and Manage Channels are required before any resource mutation',async()=>{
  for(const mutate of [f=>{f.guild.ownerId='523456789012345678';},f=>{f.state.canManage=false;},f=>{f.guild.client.user.id='523456789012345678';}]) {
    const f=fixture();mutate(f);await assert.rejects(f.run(),/owner|Manage Channels/);assert.equal(f.state.creates.length,0);assert.equal(f.state.plans.size,0);
  }
  const f=fixture();await assert.rejects(autoCreateLogChannels(f.guild,Number(owner),f.services),/identity/);assert.equal(f.state.creates.length,0);
});

test('changed managed privacy is reviewed without changing or routing that channel',async()=>{
  const f=fixture();await f.run();const row=f.state.managed.find(item=>item.category==='moderation'),channel=f.state.channels.get(row.channel_id);
  channel.permissionOverwrites.cache.set('523456789012345678',{id:'523456789012345678',allow:{bitfield:P.ViewChannel},deny:{bitfield:0n}});
  const result=await f.run();assert.ok(result.errors.some(error=>/moderation.*private/.test(error)));assert.equal(f.state.creates.length,11);
});

test('unrelated routes are preserved and route capacity is checked before creation',async()=>{
  const f=fixture();f.state.routes=[{category:'all',channel_id:'523456789012345678'}];await f.run();assert.equal(f.state.routes.length,11);
  assert.equal(f.state.routes[0].channel_id,'523456789012345678');
  const g=fixture();g.state.routes=Array.from({length:3},(_,index)=>({category:'all',channel_id:String(523456789012345678n+BigInt(index))}));
  await assert.rejects(g.run(),/route slots/);assert.equal(g.state.creates.length,0);
});

test('detection receives anti-nuke events without duplicate all-channel deliveries',()=>{
  assert.deepEqual(routeTargets([{category:'detection',channel_id:'1'},{category:'antinuke',channel_id:'2'},{category:'all',channel_id:'1'}],'antinuke'),['1','2']);
});
