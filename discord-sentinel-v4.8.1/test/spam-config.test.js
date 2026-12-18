import test from 'node:test';
import assert from 'node:assert/strict';
import {commandDefinitions,spamConfig} from '../src/discord/commands.js';

const guildId='123456789012345678',ownerId='223456789012345678';
function fixture(values={},settings={}) {
  const calls=[],audit=[],config={guild_id:guildId,enabled:1,spam_enabled:1,spam_threshold:12,
    spam_window_seconds:8,spam_action:'log',spam_score_threshold:100,spam_score_window_seconds:60,spam_delete_messages:1,...settings};
  const interaction={guildId,user:{id:ownerId},options:{
    getBoolean:name=>values[name]??null,getInteger:name=>values[name]??null,getString:name=>values[name]??null}};
  const services={guildConfig:async id=>{assert.equal(id,guildId);calls.push('read');return config;},
    db:{execute:async(sql,args)=>{
      assert.match(sql,/^UPDATE guild_security SET spam_enabled=COALESCE/);
      assert.doesNotMatch(sql,/defense|banAttackingBots|banUserAttackers/);
      calls.push({sql,args});return [{affectedRows:1}];}},
    invalidateGuild:id=>{assert.equal(id,guildId);calls.push('invalidate');},
    auditEvent:async(guild,user,type,details)=>{audit.push({guild,user,type,details});}};
  return {interaction,services,calls,audit,config};
}
test('slash command exposes explicit spam ban while retaining log and timeout actions',()=>{
  const security=commandDefinitions.find(command=>command.name==='security').toJSON();
  const option=security.options.find(sub=>sub.name==='spam-config').options.find(row=>row.name==='action');
  assert.deepEqual(option.choices.map(choice=>choice.value),['log','timeout','ban']);
  assert.match(option.description,/Separate from anti-nuke/);
  const options=security.options.find(sub=>sub.name==='spam-config').options;
  const scoreThreshold=options.find(row=>row.name==='score_threshold');
  const scoreWindow=options.find(row=>row.name==='score_window');
  assert.equal(scoreThreshold.min_value,60);assert.equal(scoreThreshold.max_value,600);
  assert.equal(scoreWindow.min_value,10);assert.equal(scoreWindow.max_value,120);
});
test('explicit spam ban changes only the spam configuration and clearly describes its requirements',async()=>{
  const f=fixture({enabled:true,threshold:5,window:3,action:'ban'});
  const output=await spamConfig(f.interaction,f.services);
  assert.deepEqual(f.calls[1].args,[true,5,3,'ban',null,null,null,guildId]);
  assert.match(output,/ACTIVE/);assert.match(output,/5 messages in 3s/);assert.match(output,/Spam action: \*\*ban\*\*/);
  assert.match(output,/Ban Members/);assert.match(output,/above the target/);assert.match(output,/bans preserve message history/);
  assert.match(output,/Spam ban score: \*\*100\*\*/);assert.match(output,/Score decay: \*\*60s\*\*/);
  assert.match(output,/default 100 usually requires two recent disjoint bursts/);
  assert.match(output,/Anti-nuke mode, ban_bots, and ban_users remain separately configured/);
  assert.deepEqual(f.audit,[{guild:guildId,user:ownerId,type:'spam_config_changed',details:{enabled:true,threshold:5,window:3,action:'ban',scoreThreshold:null,scoreWindow:null,deleteMessages:null}}]);
});
test('setting a spam action does not silently enable a disabled gate or monitor',async()=>{
  for(const settings of [{enabled:0},{spam_enabled:0},{enabled:0,spam_enabled:0}]) {
    const f=fixture({action:'ban'},settings),output=await spamConfig(f.interaction,f.services);
    assert.deepEqual(f.calls[1].args,[null,null,null,'ban',null,null,null,guildId]);
    assert.match(output,/INACTIVE/);
    if(settings.enabled===0)assert.match(output,/join gate disabled/);
    if(settings.spam_enabled===0)assert.match(output,/spam monitoring disabled/);
  }
});
test('read-only spam configuration reports effective disabled state and selected ban with no mutation',async()=>{
  for(const settings of [{enabled:0,spam_enabled:1},{enabled:1,spam_enabled:0},{enabled:'0',spam_enabled:'1'}]) {
    const f=fixture({}, {...settings,spam_action:'ban'}),output=await spamConfig(f.interaction,f.services);
    assert.match(output,/INACTIVE/);assert.match(output,/Spam action: \*\*ban\*\*/);assert.match(output,/Ban Members/);
    assert.deepEqual(f.calls,['read']);assert.deepEqual(f.audit,[]);
  }
});
test('read-only active configuration and supported older actions remain compatible',async()=>{
  for(const action of ['log','timeout','ban']) {
    const f=fixture({}, {spam_action:action}),output=await spamConfig(f.interaction,f.services);
    assert.match(output,/\*\*ACTIVE\*\*/);assert.ok(output.includes(`Spam action: **${action}**`));
    assert.deepEqual(f.calls,['read']);
  }
});
test('server-side validation rejects forged actions and malformed bounds before any storage access',async()=>{
  for(const values of [{action:'kick'},{action:'BAN'},{action:''},{action:1},{enabled:'true'},
    {threshold:4},{threshold:101},{threshold:'12'},{threshold:NaN},{window:2},{window:61},{window:3.5}]) {
    const f=fixture(values),output=await spamConfig(f.interaction,f.services);
    assert.match(output,/Choose a spam action|must be/);assert.deepEqual(f.calls,[]);assert.deepEqual(f.audit,[]);
  }
});
test('score settings persist independently without enabling monitoring or changing the selected action',async()=>{
  const f=fixture({score_threshold:240,score_window:90},{enabled:0,spam_enabled:0,spam_action:'timeout'});
  const output=await spamConfig(f.interaction,f.services);
  assert.deepEqual(f.calls[1].args,[null,null,null,null,240,90,null,guildId]);
  assert.match(output,/INACTIVE/);assert.match(output,/Spam action: \*\*timeout\*\*/);
  assert.match(output,/Spam ban score: \*\*240\*\*/);assert.match(output,/Score decay: \*\*90s\*\*/);
  assert.match(output,/disjoint qualifying burst adds up to 60 points/);assert.match(output,/decays linearly to zero/);
  assert.deepEqual(f.audit[0].details,{enabled:null,threshold:null,window:null,action:null,scoreThreshold:240,scoreWindow:90,deleteMessages:null});
});
test('read-only configuration uses saved scoring settings and never writes defaults',async()=>{
  const f=fixture({}, {spam_score_threshold:180,spam_score_window_seconds:120});
  const output=await spamConfig(f.interaction,f.services);
  assert.match(output,/Spam ban score: \*\*180\*\*/);assert.match(output,/Score decay: \*\*120s\*\*/);
  assert.deepEqual(f.calls,['read']);assert.deepEqual(f.audit,[]);
});
test('score settings reject malformed and out-of-range values before any storage access',async()=>{
  for(const values of [{score_threshold:59},{score_threshold:601},{score_threshold:60.5},{score_threshold:'100'},
    {score_threshold:NaN},{score_window:9},{score_window:121},{score_window:10.5},{score_window:'60'}]) {
    const f=fixture(values),output=await spamConfig(f.interaction,f.services);
    assert.match(output,/Spam score (threshold|window) must be/);assert.deepEqual(f.calls,[]);assert.deepEqual(f.audit,[]);
  }
});
test('score settings accept both documented boundaries',async()=>{
  for(const [scoreThreshold,scoreWindow] of [[60,10],[600,120]]) {
    const f=fixture({score_threshold:scoreThreshold,score_window:scoreWindow});
    const output=await spamConfig(f.interaction,f.services);
    assert.deepEqual(f.calls[1].args,[null,null,null,null,scoreThreshold,scoreWindow,null,guildId]);
    assert.ok(output.includes(`Spam ban score: **${scoreThreshold}**`));assert.ok(output.includes(`Score decay: **${scoreWindow}s**`));
  }
});
test('uninitialized guilds are directed to setup without writing defaults or touching defense policy',async()=>{
  const f=fixture({action:'ban'});f.services.guildConfig=async()=>null;
  assert.match(await spamConfig(f.interaction,f.services),/security init/);assert.deepEqual(f.calls,[]);assert.deepEqual(f.audit,[]);
});
test('failed configuration persistence cannot be reported as an updated spam policy',async()=>{
  const f=fixture({action:'ban'});f.services.db.execute=async()=>{throw new Error('Database unavailable');};
  await assert.rejects(spamConfig(f.interaction,f.services),/Database unavailable/);
  assert.deepEqual(f.audit,[]);assert.deepEqual(f.calls,['read']);
});
test('a removed configuration row cannot be acknowledged as an enabled ban policy',async()=>{
  const f=fixture({enabled:true,action:'ban'});f.services.db.execute=async()=>[{affectedRows:0}];
  await assert.rejects(spamConfig(f.interaction,f.services),/could not be confirmed/);
  assert.deepEqual(f.audit,[]);assert.deepEqual(f.calls,['read']);
});


test('slash command exposes an independent message-cleanup toggle without calling log mutation-free',()=>{
  const security=commandDefinitions.find(command=>command.name==='security').toJSON();
  const options=security.options.find(sub=>sub.name==='spam-config').options;
  const deletion=options.find(option=>option.name==='delete_messages');
  assert.equal(deletion.type,5);assert.match(deletion.description,/independent of member action/);
  assert.doesNotMatch(options.find(option=>option.name==='action').choices.find(choice=>choice.value==='log').name,/Log only/i);
});

test('read-only defaults show cleanup independent of log and require exact-message deletion permissions',async()=>{
  const f=fixture(),output=await spamConfig(f.interaction,f.services);
  assert.match(output,/Delete scored spam: \*\*ON\*\*/);assert.match(output,/log can still delete scored spam/);
  assert.match(output,/Only messages in the scored evidence are removed/);assert.match(output,/Unrelated history is preserved/);
  for(const permission of ['Manage Messages','View Channel','Read Message History'])assert.ok(output.includes(permission));
  assert.deepEqual(f.calls,['read']);assert.deepEqual(f.audit,[]);
});

test('explicit cleanup off changes only the cleanup setting and leaves selected member action intact',async()=>{
  for(const action of ['log','timeout','ban']) {
    const f=fixture({delete_messages:false},{spam_action:action});
    const output=await spamConfig(f.interaction,f.services);
    assert.deepEqual(f.calls[1].args,[null,null,null,null,null,null,false,guildId]);
    assert.match(output,/Delete scored spam: \*\*OFF\*\*/);assert.ok(output.includes(`Spam action: **${action}**`));
    assert.match(output,/No spam cleanup is requested/);
    assert.deepEqual(f.audit[0].details,{enabled:null,threshold:null,window:null,action:null,scoreThreshold:null,scoreWindow:null,deleteMessages:false});
  }
});

test('explicit cleanup on does not silently enable monitoring or change log to a member sanction',async()=>{
  const f=fixture({delete_messages:true},{enabled:0,spam_enabled:0,spam_action:'log',spam_delete_messages:0});
  const output=await spamConfig(f.interaction,f.services);
  assert.deepEqual(f.calls[1].args,[null,null,null,null,null,null,true,guildId]);
  assert.match(output,/INACTIVE/);assert.match(output,/Delete scored spam: \*\*ON\*\* \(inactive/);
  assert.match(output,/Spam action: \*\*log\*\*/);
});

test('forged cleanup booleans are rejected before configuration access',async()=>{
  for(const value of ['true','false',1,0,{},[]]) {
    const f=fixture({delete_messages:value}),output=await spamConfig(f.interaction,f.services);
    assert.match(output,/Spam deletion must be true or false/);assert.deepEqual(f.calls,[]);assert.deepEqual(f.audit,[]);
  }
});

test('cleanup persistence failure cannot be acknowledged or audit a successful change',async()=>{
  const f=fixture({delete_messages:true});f.services.db.execute=async()=>[{affectedRows:0}];
  await assert.rejects(spamConfig(f.interaction,f.services),/could not be confirmed/);
  assert.deepEqual(f.audit,[]);assert.deepEqual(f.calls,['read']);
});
