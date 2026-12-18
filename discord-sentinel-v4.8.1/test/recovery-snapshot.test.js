import test from 'node:test';
import assert from 'node:assert/strict';
import {validateSnapshot,canonicalJson,snapshotSummary} from '../src/recovery/schema.js';
import {captureGuildSnapshot} from '../src/recovery/capture.js';

const guildId='123456789012345678',actorId='223456789012345678',roleId='323456789012345678',categoryId='423456789012345678',channelId='523456789012345678';
function snapshot() {
  return {version:1,guildId,capturedBy:actorId,createdAt:1800000000000,guild:{name:'Guild'},
    roles:[{id:guildId,name:'@everyone',permissions:'0',managed:false,everyone:true},
      {id:roleId,name:'Verified',permissions:'0',managed:false,everyone:false}],
    channels:[{id:categoryId,type:4,name:'Category',permissionOverwrites:[]},
      {id:channelId,type:0,name:'general',parentId:categoryId,permissionOverwrites:[{id:guildId,type:0,allow:'0',deny:'1024'},{id:roleId,type:0,allow:'1024',deny:'0'}]}],
    warnings:[],excluded:['Message history']};
}
test('snapshot validation normalizes stable fields without mutating captured data',()=>{
  const input=snapshot(),before=JSON.stringify(input),result=validateSnapshot(input);
  assert.equal(result.guild.systemChannelFlags,'0');assert.deepEqual(result.channels[1].availableTags,[]);
  assert.equal(result.channels[1].bitrate,null);assert.equal(JSON.stringify(input),before);
  assert.deepEqual(validateSnapshot(result),result);assert.equal(snapshotSummary(result).overwrites,2);
});
test('stable canonical JSON rejects accessors, cycles, unsafe prototypes and non-JSON values',()=>{
  assert.equal(canonicalJson({z:1,a:{y:2,x:3}}),'{'+'"a":{"x":3,"y":2},"z":1}');
  const getter={};Object.defineProperty(getter,'bad',{enumerable:true,get(){throw new Error('Do not invoke');}});
  const cycle={};cycle.self=cycle;
  for(const input of [getter,cycle,new Date(),{x:undefined},{x:NaN},JSON.parse('{"__proto__":{}}'),{x:1n}])
    assert.throws(()=>canonicalJson(input),/Invalid/);
});
test('duplicate IDs, missing role references and parent dependencies fail closed',()=>{
  for(const mutate of [
    value=>value.roles.push({...value.roles[1]}),
    value=>value.channels.push({...value.channels[0]}),
    value=>value.channels[1].permissionOverwrites[0].id='623456789012345678',
    value=>value.channels[1].parentId='623456789012345678',
    value=>value.channels[1].parentId=channelId,
    value=>value.roles[0].everyone=false,
    value=>value.guild.systemChannelId=categoryId,
    value=>value.channels[1].permissionOverwrites[0].allow='1024',
    value=>value.channels[1].type=11,
    value=>value.channels[1].permissionOverwrites.push({...value.channels[1].permissionOverwrites[0]})
  ]) {const value=snapshot();mutate(value);assert.throws(()=>validateSnapshot(value),/Invalid/);}
});
test('snapshot bounds reject excessive objects, oversized text and out-of-range permissions',()=>{
  for(const mutate of [
    value=>value.channels=Array.from({length:1001},()=>value.channels[0]),
    value=>value.roles[1].permissions=(1n<<128n).toString(),
    value=>value.channels[1].name='x'.repeat(101),
    value=>value.roles[1].name='bad\u0000role',
    value=>value.channels[1].permissionOverwrites=Array.from({length:251},()=>({id:guildId,type:0,allow:'0',deny:'0'})),
    value=>value.unknown='not allowed'
  ]) {const value=snapshot();mutate(value);assert.throws(()=>validateSnapshot(value),/Invalid/);}
});
test('forum metadata preserves tags and reaction references with explicit unsupported-asset warnings',()=>{
  const value=snapshot();Object.assign(value.channels[1],{type:15,availableTags:[{id:'723456789012345678',name:'Help',moderated:true,emojiName:'✅'}],
    defaultReactionEmoji:{emojiName:'✅'},defaultSortOrder:0,defaultForumLayout:1,defaultThreadRateLimitPerUser:4});
  const result=validateSnapshot(value).channels[1];assert.equal(result.availableTags[0].emojiId,null);
  assert.equal(result.defaultReactionEmoji.emojiName,'✅');assert.equal(result.defaultThreadRateLimitPerUser,4);
});
function guildFixture() {
  const calls=[],source=snapshot();
  const guild={id:guildId,name:'Fresh guild',description:null,systemChannelFlags:{bitfield:0},preferredLocale:'en-US'};
  const roles=new Map(source.roles.map(role=>[role.id,{...role,guild,permissions:{bitfield:BigInt(role.permissions)}}]));
  const channels=new Map(source.channels.map(channel=>[channel.id,{...channel,guildId,
    permissionOverwrites:{cache:new Map(channel.permissionOverwrites.map(overwrite=>[overwrite.id,{...overwrite,allow:{bitfield:BigInt(overwrite.allow)},deny:{bitfield:BigInt(overwrite.deny)}}]))}}]));
  channels.set('823456789012345678',{id:'823456789012345678',guildId,type:11,isThread:()=>true});
  guild.fetch=async()=>{calls.push('guild:fresh');return guild;};
  guild.roles={fetch:async()=>{calls.push('roles:fresh');return roles;}};
  guild.channels={fetch:async()=>{calls.push('channels:fresh');return channels;}};
  Object.defineProperty(guild,'members',{get(){throw new Error('Member records must not be captured');}});
  Object.defineProperty(guild,'fetchWebhooks',{get(){throw new Error('Webhook credentials must not be captured');}});
  return {guild,calls,roles,channels};
}
test('capture performs fresh metadata reads and excludes threads, messages, members and credentials',async()=>{
  const f=guildFixture();const result=await captureGuildSnapshot(f.guild,actorId,{now:1800000000000});
  assert.deepEqual(f.calls,['guild:fresh','roles:fresh','channels:fresh']);
  assert.equal(result.guild.name,'Fresh guild');assert.equal(result.channels.length,2);
  assert.ok(result.warnings.some(warning=>warning.includes('unsupported channel')));
  assert.ok(result.excluded.includes('Webhook credentials and integrations'));
});
test('capture rejects mixed-guild records and identity mismatches',async()=>{
  const mixed=guildFixture();mixed.channels.get(channelId).guildId='923456789012345678';
  await assert.rejects(captureGuildSnapshot(mixed.guild,actorId),/another guild/);
  const wrong=guildFixture();wrong.guild.fetch=async()=>({id:'923456789012345678'});
  await assert.rejects(captureGuildSnapshot(wrong.guild,actorId),/identity mismatch/);
});
