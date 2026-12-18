import test from 'node:test';
import assert from 'node:assert/strict';
import {GuildChannelManager,ChannelType} from 'discord.js';
import {deliverSecurityAlert} from '../src/alerts/dispatcher.js';
import {repairSentinelReferences} from '../src/recovery/service.js';
import {setupQuarantine} from '../src/security/quarantine.js';

const guildId='123456789012345678',ownerId='223456789012345678',botId='323456789012345678';
const channelId='423456789012345678',oldChannelId='523456789012345678';
const planId='11111111-1111-4111-8111-111111111111';

/** Real SDK fetch implementation, with only the REST transport/channel factory
 * replaced. This deliberately does not imitate the manager's call signature. */
function fixture() {
  const requests=[],additions=[],sent=[],everyone={id:guildId,permissions:{bitfield:0n}},me={id:botId,permissions:{has:()=>true}};
  const channel={id:channelId,guildId,type:ChannelType.GuildText,
    permissionsFor:subject=>({has:()=>subject!==everyone}),send:async payload=>sent.push(payload)};
  const guild={id:guildId,ownerId,fetch:async()=>guild,roles:{everyone,fetch:async()=>new Map([[guildId,everyone]])},
    members:{fetchMe:async options=>{assert.equal(options.force,true);return me;}}};
  const client={user:{id:botId},rest:{get:async route=>{
    requests.push(route);
    if(route!==`/channels/${channelId}`)throw new Error('Invalid channel_id: [object Object] is not a snowflake');
    return {id:channelId,guild_id:guildId,type:ChannelType.GuildText};
  }},channels:{_add:(data,actualGuild,options)=>{assert.equal(actualGuild,guild);additions.push(options);return channel;}}};
  const manager={guild,client,cache:new Map([[channelId,{id:channelId,stale:true}]])};
  manager.fetch=GuildChannelManager.prototype.fetch.bind(manager);guild.client=client;guild.channels=manager;
  return {guild,manager,channel,requests,additions,sent,everyone,me};
}

test('installed SDK requires a channel ID first and fetch options second',async()=>{
  const f=fixture();
  await assert.rejects(f.manager.fetch({channel:channelId,force:true}),/Invalid channel_id/);
  assert.equal(decodeURIComponent(f.requests[0]),'/channels/[object Object]');
  assert.equal(await f.manager.fetch(channelId,{force:true,cache:false}),f.channel);
  assert.equal(f.requests[1],`/channels/${channelId}`);assert.deepEqual(f.additions,[{cache:false}]);
});

test('security alert delivery uses the real SDK to bypass cached channels and verify current privacy',async()=>{
  const f=fixture();
  const result=await deliverSecurityAlert(f.guild,'antinuke','Confirmed attributed activity',{},
    {getManagedLogChannels:async()=>[],listAlertRoutes:async()=>[{category:'antinuke',channel_id:channelId}]});
  assert.deepEqual(result,{attempted:1,sent:1,failed:0});assert.deepEqual(f.requests,[`/channels/${channelId}`]);
  assert.equal(f.sent.length,1);assert.deepEqual(f.sent[0].allowedMentions,{parse:[],repliedUser:false});
});

test('quarantine setup reads its configured channel through the real SDK before any setup mutation',async()=>{
  const f=fixture();let queries=0;
  const db={execute:async sql=>{
    queries++;
    if(sql.startsWith('SELECT * FROM guild_security'))return [[{guild_id:guildId,quarantine_channel_id:channelId}]];
    assert.match(sql,/^SELECT details FROM security_events/);
    throw new Error('Stop after the fresh channel read');
  }};
  await assert.rejects(setupQuarantine(f.guild,ownerId,db),/Stop after the fresh channel read/);
  assert.deepEqual(f.requests,[`/channels/${channelId}`]);assert.equal(queries,2);assert.equal(f.sent.length,0);
});

test('recovery reference repair fetches the mapped channel through the installed SDK before its compare-and-swap',async()=>{
  const f=fixture(),writes=[];
  const record={id:planId,guildId,status:'completed',referenceReport:null,
    plan:{sentinelReferences:{gate:{alert_channel_id:oldChannelId},routes:[],logs:[],defenseAlertId:null}},
    mappings:[{kind:'channel',oldId:oldChannelId,newId:channelId,status:'created'}]};
  const db={beginTransaction:async()=>{},commit:async()=>{},rollback:async()=>{},execute:async(sql,args)=>{
    if(sql.startsWith('SELECT * FROM guild_security'))return [[{alert_channel_id:oldChannelId}]];
    writes.push({sql,args});assert.ok(f.requests.length>0);
    if(sql.startsWith('UPDATE guild_security')){assert.deepEqual(args,[channelId,guildId,oldChannelId]);return [{affectedRows:1}];}
    assert.match(sql,/^INSERT INTO security_events/);return [{affectedRows:1}];
  }};
  const results=await repairSentinelReferences(db,f.guild,planId,ownerId,{},
    {getRestorePlan:async()=>record,defenseConfig:async()=>({policy:{alertChannelId:null}}),
      setReferenceReport:async()=>{},listAlertRoutes:async()=>[]});
  assert.deepEqual(f.requests,[`/channels/${channelId}`]);
  assert.ok(results.some(row=>row.reference==='alert_channel_id'&&row.status==='repaired'));
  assert.equal(writes.length,2);
});

test('a current public destination remains blocked when the SDK bypasses a stale cache entry',async t=>{
  const f=fixture();f.channel.permissionsFor=()=>({has:()=>true});
  t.mock.method(console,'log',()=>{});
  const result=await deliverSecurityAlert(f.guild,'raid','Private incident',{},
    {getManagedLogChannels:async()=>[],listAlertRoutes:async()=>[{category:'raid',channel_id:channelId}]});
  assert.equal(result.sent,0);assert.equal(result.failed,1);assert.equal(f.sent.length,0);
  assert.deepEqual(f.requests,[`/channels/${channelId}`]);
});
