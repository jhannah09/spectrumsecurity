import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {deliverSecurityAlert,sendSecurityAlert,alertQueueState} from '../src/alerts/dispatcher.js';

function fixture({privateChannel=true,canSend=true}={}) {
  const sent=[],fetches=[],everyone={},me={};
  const channel={guildId:'123456789012345678',send:async payload=>sent.push(payload),
    permissionsFor:subject=>({has:permission=>subject===everyone ? !privateChannel : canSend})};
  const guild={id:channel.guildId,roles:{everyone},members:{fetchMe:async args=>{assert.equal(args.force,true);return me;}},
    channels:{fetch:async(id,options)=>{assert.equal(typeof id,'string');assert.equal(options.force,true);fetches.push(id);return channel;}}};
  const services={getManagedLogChannels:async()=>[],listAlertRoutes:async()=>[{category:'all',channel_id:'one'},{category:'raid',channel_id:'one'}]};
  return {guild,sent,fetches,services,channel};
}
test('routed alerts freshly verify privacy and permissions and never mention users',async()=>{
  const f=fixture();
  const result=await deliverSecurityAlert(f.guild,'raid','hello <@123>',{},f.services);
  assert.equal(result.sent,1);assert.deepEqual(f.fetches,['one']);
  assert.deepEqual(f.sent[0].allowedMentions,{parse:[],repliedUser:false});
});
test('changed privacy or unavailable bot permissions block security alert delivery',async t=>{
  t.mock.method(console,'log',()=>{});
  for(const options of [{privateChannel:false},{canSend:false}]) {
    const f=fixture(options);assert.equal((await deliverSecurityAlert(f.guild,'raid','private',{},f.services)).failed,1);
    assert.equal(f.sent.length,0);
  }
});
test('alert messages redact credentials and bound text before sending',async()=>{
  const f=fixture(),old=process.env.DISCORD_TOKEN;process.env.DISCORD_TOKEN='local-only-test-secret';
  try {await deliverSecurityAlert(f.guild,'raid','local-only-test-secret '+'.'.repeat(3000),{},f.services);}
  finally {if(old===undefined) delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=old;}
  const delivered=f.sent[0].embeds?.[0]?.description??f.sent[0].content;
  assert.ok(delivered.length<=1900);assert.ok(!delivered.includes('local-only-test-secret'));
});
test('notification backlog is bounded and returns without waiting for Discord',async t=>{
  t.mock.method(console,'log',()=>{});
  const f=fixture();let unblock;const waiting=new Promise(resolve=>{unblock=resolve;});
  f.services.listAlertRoutes=async()=>{await waiting;return [];};
  const results=await Promise.all(Array.from({length:40},()=>sendSecurityAlert(f.guild,'raid','event',{},f.services)));
  assert.ok(results.some(result=>result.dropped));assert.ok(alertQueueState().pending<=20);
  assert.ok(alertQueueState().active<=4);unblock();
  for(let i=0;i<30&&alertQueueState().active;i++) await new Promise(resolve=>setImmediate(resolve));
  assert.equal(alertQueueState().pending,0);
});

test('managed logs reject extra View Channel grants even when everyone stays denied',async t=>{
  t.mock.method(console,'log',()=>{});
  const f=fixture(),owner='223456789012345678',bot='323456789012345678',foreign='423456789012345678';
  f.guild.ownerId=owner;f.guild.client={user:{id:bot}};f.guild.fetch=async()=>f.guild;f.guild.roles.fetch=async()=>{};
  f.channel.id='one';f.channel.type=0;
  f.channel.permissionOverwrites={cache:new Map([
    [f.guild.id,{id:f.guild.id,allow:0n,deny:P.ViewChannel}],
    [bot,{id:bot,allow:P.ViewChannel,deny:0n}],
    [owner,{id:owner,allow:P.ViewChannel,deny:0n}],
    [foreign,{id:foreign,allow:P.ViewChannel,deny:0n}]
  ])};
  f.services.getManagedLogChannels=async()=>[{channel_id:'one'}];
  assert.equal((await deliverSecurityAlert(f.guild,'ban','private evidence',{},f.services)).failed,1);assert.equal(f.sent.length,0);
  f.channel.permissionOverwrites.cache.delete(foreign);
  assert.equal((await deliverSecurityAlert(f.guild,'ban','private evidence',{},f.services)).sent,1);
  f.guild.ownerId=foreign;
  assert.equal((await deliverSecurityAlert(f.guild,'ban','after ownership transfer',{},f.services)).failed,1);assert.equal(f.sent.length,1);
});
