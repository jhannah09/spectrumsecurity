import test from 'node:test';
import assert from 'node:assert/strict';
import {MessageFlags} from 'discord.js';
import {handleSecurityCommand,commandDefinitions} from '../src/discord/commands.js';
const gid='123456789012345678',owner='223456789012345678',other='323456789012345678';
function fixture(sub='disable') {
  const state={owner,fetches:0,locks:0,replies:[],manager:false,beforeLock:null};
  const guild={id:gid,ownerId:other,fetch:async()=>{state.fetches++;return {...guild,ownerId:state.owner};}};
  const interaction={guild,guildId:gid,user:{id:owner},commandName:'security',isChatInputCommand:()=>true,
    memberPermissions:{has:()=>state.manager},options:{getSubcommand:()=>sub,getBoolean:()=>false},
    deferReply:async value=>{assert.equal(value.flags,MessageFlags.Ephemeral);},editReply:async value=>state.replies.push(value)};
  const services={withGuildLock:async(id,callback,options)=>{state.locks++;assert.equal(id,gid);assert.equal(options.priority,50);
    if(state.beforeLock)state.beforeLock();return callback({execute:async()=>{throw new Error('Unexpected database mutation');}});}};
  return {state,guild,interaction,services,text:()=>state.replies.map(row=>typeof row==='string'?row:row.content).join('\n')};
}
test('security accepts the fresh actual owner despite stale cache and missing manager flags',async()=>{
  const f=fixture();await handleSecurityCommand(f.interaction,f.services);
  assert.match(f.text(),/No changes made/);assert.equal(f.state.fetches,2);assert.equal(f.state.locks,1);
});
test('cached owner or administrator cannot override a different fresh actual owner',async()=>{
  const f=fixture();f.guild.ownerId=owner;f.state.owner=other;f.state.manager=true;
  await handleSecurityCommand(f.interaction,f.services);
  assert.match(f.text(),/Only the current server owner/);assert.match(f.text(),new RegExp(other));assert.match(f.text(),new RegExp(owner));
  assert.equal(f.state.locks,0);
});
test('ownership transfer while queued stops security changes before database work',async()=>{
  const f=fixture();f.state.beforeLock=()=>{f.state.owner=other;};await handleSecurityCommand(f.interaction,f.services);
  assert.match(f.text(),/Only the current server owner/);assert.equal(f.state.fetches,2);assert.equal(f.state.locks,1);
});
test('whoami shows fresh Discord owner and invoker IDs privately without locks or writes',async()=>{
  const f=fixture('whoami');await handleSecurityCommand(f.interaction,f.services);
  assert.match(f.text(),new RegExp(gid));assert.match(f.text(),new RegExp(owner));assert.match(f.text(),/Owner verified: YES/);
  assert.equal(f.state.locks,0);assert.equal(f.state.fetches,1);assert.deepEqual(f.state.replies[0].allowedMentions,{parse:[]});
  f.state.owner=other;await handleSecurityCommand(f.interaction,f.services);assert.match(f.text(),/Owner verified: NO/);
});
test('failed owner lookup cannot fall back to cached authority or leak raw errors',async()=>{
  const f=fixture();f.guild.ownerId=owner;f.guild.fetch=async()=>{throw new Error('private credentials unavailable');};
  await handleSecurityCommand(f.interaction,f.services);assert.match(f.text(),/Could not verify/);
  assert.doesNotMatch(f.text(),/private credentials/);assert.equal(f.state.locks,0);
});
test('whoami fits the Discord subcommand limit and is present for automatic registration',()=>{
  const security=commandDefinitions.find(command=>command.name==='security').toJSON();
  assert.ok(security.options.length<=25);assert.ok(security.options.some(option=>option.name==='whoami'));
});
