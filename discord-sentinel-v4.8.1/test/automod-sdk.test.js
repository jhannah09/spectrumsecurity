import test from 'node:test';
import assert from 'node:assert/strict';
import {Client,Collection,GuildChannelManager,AutoModerationRuleManager,AutoModerationRule,
  ChannelType,AutoModerationActionType as Action,AutoModerationRuleTriggerType as Trigger} from 'discord.js';
import {configureAutomod,buildAutomodPlan,canonicalAutomodRule} from '../src/discord/automod.js';

const guildId='123456789012345678',botId='223456789012345678',ownerId='323456789012345678';
const channelId='423456789012345678';
const wire=value=>JSON.parse(JSON.stringify(value));

/** Use the installed SDK's managers, resolver, request serializer and response
 * models. Only network transport and database persistence are replaced. */
function fixture(t) {
  const client=new Client({intents:[]});client.user={id:botId};t.after(()=>client.destroy());
  const calls=[],stored=new Map(),rows=new Map(),everyone={id:guildId};
  const state={configuredChannelId:channelId,private:true,canSend:true,type:ChannelType.GuildText,foreign:false};
  const me={id:botId,permissions:{has:()=>true}};
  const guild={id:guildId,ownerId,client,roles:{everyone,cache:new Collection([[guildId,everyone]]),
    resolveId:value=>typeof value==='string'?value:value.id},members:{fetchMe:async options=>{assert.equal(options.force,true);return me;}}};
  guild.channels=new GuildChannelManager(guild);
  guild.channels.cache.set(channelId,{id:channelId,stale:true,permissionsFor:()=>({has:()=>false})});
  const channel={id:channelId,guildId,permissionsFor:member=>({has:()=>member===everyone?!state.private:state.canSend})};
  Object.defineProperty(channel,'type',{get:()=>state.type});
  client.channels._add=(data,actualGuild,{cache=true}={})=>{
    assert.equal(actualGuild,guild);assert.equal(data.id,channelId);
    if(cache)guild.channels.cache.set(data.id,channel);return channel;
  };
  const rulesRoute=`/guilds/${guildId}/auto-moderation/rules`;
  const assertActions=body=>{
    const alert=body.actions.find(action=>action.type===Action.SendAlertMessage);
    assert.ok(alert);assert.equal(alert.metadata.channel_id,channelId);assert.equal(typeof alert.metadata.channel_id,'string');
    assert.ok(!JSON.stringify(body).includes('[object Object]'));
  };
  client.rest.get=async route=>{
    calls.push({method:'GET',route});
    if(route===`/channels/${channelId}`)return {id:channelId,guild_id:state.foreign?ownerId:guildId,type:state.type};
    if(route===rulesRoute)return [...stored.values()].map(wire);
    if(route.startsWith(`${rulesRoute}/`))return wire(stored.get(route.split('/').at(-1)));
    throw new Error('Invalid channel_id is not a snowflake');
  };
  client.rest.post=async(route,{body})=>{
    assert.equal(route,rulesRoute);body=wire(body);assertActions(body);
    const slot=body.trigger_type===Trigger.MentionSpam?'mentions':body.trigger_type===Trigger.Spam?'spam':'language';
    assert.equal(rows.get(slot)?.status,'running');
    const id=String(523456789012345678n+BigInt(stored.size));
    const raw={id,guild_id:guildId,creator_id:botId,...body};stored.set(id,raw);
    calls.push({method:'POST',route,body});return wire(raw);
  };
  client.rest.patch=async(route,{body})=>{
    const id=route.split('/').at(-1);assert.ok(stored.has(id));body=wire(body);assertActions(body);
    assert.equal([...rows.values()].find(row=>row.rule_id===id)?.status,'running');
    const raw={...stored.get(id),...body};stored.set(id,raw);calls.push({method:'PATCH',route,body});return wire(raw);
  };
  guild.autoModerationRules=new AutoModerationRuleManager(guild);
  const db={execute:async(sql,args)=>{
    if(sql.startsWith('SELECT alert_channel_id'))return [[{alert_channel_id:state.configuredChannelId}]];
    if(sql.startsWith('SELECT * FROM managed_automod_rules'))return [[...rows.values()].map(row=>({...row,definition:JSON.stringify(row.definition)}))];
    assert.match(sql,/^INSERT INTO managed_automod_rules/);
    const [guild_id,slot,rule_id,status,definition]=args;assert.equal(guild_id,guildId);
    rows.set(slot,{guild_id,slot,rule_id,status,definition:JSON.parse(definition)});calls.push({method:'JOURNAL',slot,status});
    return [{affectedRows:1}];
  }};
  return {client,guild,db,calls,state,rows,stored,channel,
    mutations:()=>calls.filter(call=>['POST','PATCH'].includes(call.method))};
}

test('AutoMod configuration uses installed SDK channel lookup and create serializers with a real snowflake',async t=>{
  const f=fixture(t);
  const result=await configureAutomod(f.guild,{profile:'balanced',mode:'observe'},f.db);
  assert.match(result,/mentions: active/);assert.match(result,/spam: active/);
  assert.equal(f.mutations().length,2);assert.equal(f.stored.size,2);
  const channelFetch=f.calls.findIndex(call=>call.route===`/channels/${channelId}`);
  const firstJournal=f.calls.findIndex(call=>call.method==='JOURNAL');
  assert.ok(channelFetch>=0&&channelFetch<firstJournal);
  const desired=buildAutomodPlan({profile:'balanced',mode:'observe',alertChannelId:channelId});
  for(const item of desired) {
    const row=f.rows.get(item.slot),rule=f.guild.autoModerationRules.cache.get(row.rule_id);
    assert.ok(rule instanceof AutoModerationRule);assert.equal(row.status,'active');
    assert.equal(rule.actions[0].metadata.channelId,channelId);
    assert.equal(item.options.actions[0].metadata.channel,channelId);
    assert.deepEqual(canonicalAutomodRule(rule),canonicalAutomodRule(item.options));
  }
});

test('installed SDK AutoMod edits preserve rule IDs and serialize alert actions when enabling enforcement',async t=>{
  const f=fixture(t);await configureAutomod(f.guild,{profile:'balanced',mode:'observe'},f.db);
  const ids=[...f.stored.keys()];
  await configureAutomod(f.guild,{profile:'balanced',mode:'observe'},f.db);
  assert.equal(f.mutations().length,2);
  const result=await configureAutomod(f.guild,{profile:'balanced',mode:'enforce'},f.db);
  assert.match(result,/mentions: active/);assert.match(result,/spam: active/);
  assert.deepEqual([...f.stored.keys()],ids);assert.equal(f.mutations().filter(call=>call.method==='POST').length,2);
  const edits=f.mutations().filter(call=>call.method==='PATCH');assert.equal(edits.length,2);
  for(const edit of edits) {
    assert.ok(edit.body.actions.some(action=>action.type===Action.BlockMessage));
    assert.equal(edit.body.actions.find(action=>action.type===Action.SendAlertMessage).metadata.channel_id,channelId);
    assert.ok(!Object.hasOwn(edit.body,'trigger_type'));
  }
  await configureAutomod(f.guild,{profile:'balanced',mode:'enforce'},f.db);
  assert.equal(f.mutations().length,4);
});

test('fresh public or unusable alert channels are rejected before native journals or rule writes',async t=>{
  for(const patch of [{private:false},{canSend:false},{type:ChannelType.GuildVoice},{foreign:true}]) {
    const f=fixture(t);Object.assign(f.state,patch);
    await assert.rejects(configureAutomod(f.guild,{profile:'balanced'},f.db),/Alert channel|GuildChannelUnowned|another guild|does not belong/i);
    assert.equal(f.mutations().length,0);assert.equal(f.rows.size,0);
    assert.ok(f.calls.some(call=>call.route===`/channels/${channelId}`));
  }
});

test('malformed alert channel configuration cannot become a native rule or running journal',async t=>{
  for(const configuredChannelId of ['[object Object]',{id:channelId}]) {
    const f=fixture(t);f.state.configuredChannelId=configuredChannelId;
    await assert.rejects(configureAutomod(f.guild,{profile:'balanced'},f.db),/channel|snowflake/i);
    assert.equal(f.rows.size,0);assert.equal(f.mutations().length,0);
  }
});
