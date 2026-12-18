import test from 'node:test';
import assert from 'node:assert/strict';
import {AutoModerationActionType as Action,AutoModerationRuleTriggerType as Trigger,
  AutoModerationRuleKeywordPresetType as Preset,ChannelType,PermissionFlagsBits as Permission} from 'discord.js';
import {automodCommand,buildAutomodPlan,canonicalAutomodRule,configureAutomod,
  disableAutomod,automodStatus,handleAutomodCommand} from '../src/discord/automod.js';

const alertId='323456789012345678';
const clone=value=>JSON.parse(JSON.stringify(value));
function fixture() {
  const events=[],rows=new Map(),rules=new Map();
  let serial=0;
  const me={id:'bot',permissions:{has:()=>true}};
  const everyone={id:'123456789012345678'};
  const channel={id:alertId,type:ChannelType.GuildText,
    permissionsFor:member=>({has:permissions=>member===everyone ? false : true})};
  const actual=options=>({...clone(options),id:`rule-${++serial}`,creatorId:'bot',
    exemptRoles:new Map((options.exemptRoles||[]).map(id=>[id,{}])),
    exemptChannels:new Map((options.exemptChannels||[]).map(id=>[id,{}]))});
  const db={execute:async(sql,args)=>{
    if(sql.startsWith('SELECT alert_channel_id')) return [[{alert_channel_id:alertId}]];
    if(sql.startsWith('SELECT policy')) return [[{policy:JSON.stringify({alertChannelId:alertId})}]];
    if(sql.startsWith('SELECT * FROM managed_automod_rules')) return [[...rows.values()].map(row=>({...row,definition:JSON.stringify(row.definition)}))];
    assert.ok(sql.startsWith('INSERT INTO managed_automod_rules'),sql);
    const [guild_id,slot,rule_id,status,definition]=args;
    events.push(`journal:${slot}:${status}`);
    rows.set(slot,{guild_id,slot,rule_id,status,definition:JSON.parse(definition)});
    return [{affectedRows:1}];
  }};
  const guild={id:everyone.id,ownerId:'owner',client:{user:{id:'bot'}},roles:{everyone},
    members:{fetchMe:async options=>{assert.equal(options.force,true);return me;}},
    channels:{fetch:async(id,options)=>{assert.equal(id,alertId);assert.deepEqual(options,{force:true});return channel;}},
    autoModerationRules:{
      fetch:async options=>{assert.equal(options.cache,false);
        if(options.autoModerationRule){assert.equal(options.force,true);return rules.get(options.autoModerationRule);}
        return rules;},
      create:async options=>{
        const slot=buildAutomodPlan({profile:'strict',alertChannelId:alertId}).find(x=>x.options.triggerType===options.triggerType).slot;
        assert.equal(rows.get(slot).status,'running');
        events.push(`create:${slot}`);const rule=actual(options);rules.set(rule.id,rule);return rule;
      },
      edit:async(id,options)=>{
        const row=[...rows.values()].find(x=>x.rule_id===id);assert.equal(row.status,'running');
        events.push(`edit:${row.slot}`);
        const before=rules.get(id),rule={...before,...clone(options)};
        // Reason is an audit-log argument, not part of the persisted native definition.
        rules.set(id,rule);return rule;
      }
    }};
  return {events,rows,rules,db,guild,me,everyone,channel,actual};
}

test('balanced plan observes mention raids and spam without blocking by default',()=>{
  const plan=buildAutomodPlan({alertChannelId:alertId});
  assert.deepEqual(plan.map(p=>p.slot),['mentions','spam']);
  assert.equal(plan[0].options.triggerType,Trigger.MentionSpam);
  assert.deepEqual(plan[0].options.triggerMetadata,{mentionTotalLimit:5,mentionRaidProtectionEnabled:true});
  for(const rule of plan) assert.deepEqual(rule.options.actions,[{type:Action.SendAlertMessage,metadata:{channel:alertId}}]);
});
test('strict enforcement adds all requested native presets and message blocking',()=>{
  const plan=buildAutomodPlan({profile:'strict',mode:'enforce',alertChannelId:alertId});
  assert.equal(plan.length,3);
  assert.deepEqual(plan[2].options.triggerMetadata.presets,[Preset.Profanity,Preset.SexualContent,Preset.Slurs]);
  for(const rule of plan) assert.equal(rule.options.actions[0].type,Action.BlockMessage);
  assert.throws(()=>buildAutomodPlan({mode:'unknown',alertChannelId:alertId}),/Mode/);
  assert.throws(()=>buildAutomodPlan({profile:'unknown',alertChannelId:alertId}),/Profile/);
  assert.throws(()=>buildAutomodPlan({alertChannelId:'not-an-id'}),/valid private/);
});
test('canonicalization normalizes SDK defaults, collection IDs and action order',()=>{
  const plan=buildAutomodPlan({mode:'enforce',alertChannelId:alertId})[0].options;
  const fromSdk={...clone(plan),triggerMetadata:{...plan.triggerMetadata,keywordFilter:[],regexPatterns:[],presets:[],allowList:[]},
    actions:[{type:Action.SendAlertMessage,metadata:{channelId:alertId,durationSeconds:null,customMessage:null}},
      {type:Action.BlockMessage,metadata:{channelId:null,durationSeconds:null,customMessage:null}}],
    exemptRoles:new Map(),exemptChannels:new Map()};
  assert.deepEqual(canonicalAutomodRule(fromSdk),canonicalAutomodRule(plan));
  fromSdk.exemptRoles.set('exemption',{});
  assert.notDeepEqual(canonicalAutomodRule(fromSdk),canonicalAutomodRule(plan));
});
test('every native create is preceded by durable planned and running journal writes',async()=>{
  const f=fixture();
  const output=await configureAutomod(f.guild,{profile:'strict',mode:'enforce'},f.db);
  assert.match(output,/strict · enforce/);
  for(const slot of ['mentions','spam','language']) {
    assert.equal(f.rows.get(slot).status,'active');
    const index=f.events.indexOf(`create:${slot}`);
    assert.deepEqual(f.events.slice(index-2,index),[`journal:${slot}:planned`,`journal:${slot}:running`]);
  }
  assert.equal(f.rules.size,3);
});
test('repeated identical setup does not mutate rules or add duplicates',async()=>{
  const f=fixture();
  await configureAutomod(f.guild,{profile:'balanced',mode:'observe'},f.db);f.events.length=0;
  await configureAutomod(f.guild,{profile:'balanced',mode:'observe'},f.db);
  assert.deepEqual(f.events,[]);assert.equal(f.rules.size,2);
});
test('mode changes update only unchanged owned rule IDs after journal writes',async()=>{
  const f=fixture();await configureAutomod(f.guild,{profile:'balanced',mode:'observe'},f.db);f.events.length=0;
  await configureAutomod(f.guild,{profile:'balanced',mode:'enforce'},f.db);
  for(const slot of ['mentions','spam']) {
    const index=f.events.indexOf(`edit:${slot}`);
    assert.deepEqual(f.events.slice(index-2,index),[`journal:${slot}:planned`,`journal:${slot}:running`]);
    assert.ok(f.rows.get(slot).definition.current.actions.some(a=>a.type===Action.BlockMessage));
  }
});
test('switching strict to balanced disables the owned language rule without deleting it',async()=>{
  const f=fixture();await configureAutomod(f.guild,{profile:'strict'},f.db);
  const languageId=f.rows.get('language').rule_id;
  await configureAutomod(f.guild,{profile:'balanced'},f.db);
  assert.equal(f.rows.get('language').status,'disabled');
  assert.equal(f.rules.get(languageId).enabled,false);assert.equal(f.rules.size,3);
});
test('an unrelated rule claiming the same native trigger is preserved',async()=>{
  const f=fixture(),native=f.actual(buildAutomodPlan({alertChannelId:alertId})[0].options);
  native.creatorId='some-other-bot';f.rules.set(native.id,native);
  const output=await configureAutomod(f.guild,{profile:'balanced'},f.db);
  assert.match(output,/existing native rule/);assert.equal(f.rules.get(native.id).enabled,true);
  assert.equal(f.rows.has('mentions'),false);assert.equal(f.rows.get('spam').status,'active');
});
test('rule names never establish ownership and external drift blocks edits and disabling',async()=>{
  for(const drift of [rule=>{rule.creatorId='other';},rule=>{rule.name='renamed externally';},
    rule=>{rule.actions=[];},rule=>{rule.exemptChannels=['new-exemption'];},rule=>{rule.enabled=false;}]) {
    const f=fixture();await configureAutomod(f.guild,{profile:'balanced'},f.db);
    const id=f.rows.get('mentions').rule_id;drift(f.rules.get(id));f.events.length=0;
    const output=await disableAutomod(f.guild,f.db);
    assert.match(output,/manual review/);assert.equal(f.rows.get('mentions').status,'review');
    assert.ok(!f.events.includes('edit:mentions'));
  }
});
test('running and review operations are never blindly retried after a restart',async()=>{
  for(const status of ['running','review']) {
    const f=fixture();f.rows.set('mentions',{guild_id:f.guild.id,slot:'mentions',rule_id:null,status,
      definition:{version:1,current:null,target:canonicalAutomodRule(buildAutomodPlan({alertChannelId:alertId})[0].options)}});
    const output=await configureAutomod(f.guild,{profile:'balanced'},f.db);
    assert.match(output,/manual review required/);assert.ok(!f.events.includes('create:mentions'));
  }
});
test('tracked rules are re-fetched before mutation so a late administrator edit is preserved',async()=>{
  const f=fixture();await configureAutomod(f.guild,{profile:'balanced'},f.db);f.events.length=0;
  const fetch=f.guild.autoModerationRules.fetch;
  f.guild.autoModerationRules.fetch=async options=>{
    const result=await fetch(options);
    if(options.autoModerationRule===f.rows.get('mentions').rule_id) result.triggerMetadata.mentionTotalLimit=20;
    return result;
  };
  await configureAutomod(f.guild,{profile:'balanced',mode:'enforce'},f.db);
  assert.equal(f.rows.get('mentions').status,'review');assert.ok(!f.events.includes('edit:mentions'));
});
test('an ambiguous create failure is journaled for review and cannot cause duplicate rules',async()=>{
  const f=fixture(),create=f.guild.autoModerationRules.create;
  f.guild.autoModerationRules.create=async options=>{
    if(options.triggerType===Trigger.MentionSpam){await create(options);throw new Error('response lost');}
    return create(options);
  };
  await configureAutomod(f.guild,{profile:'balanced'},f.db);
  assert.equal(f.rows.get('mentions').status,'review');assert.equal(f.rows.get('mentions').rule_id,null);
  assert.equal(f.rules.size,2);f.events.length=0;
  await configureAutomod(f.guild,{profile:'balanced'},f.db);
  assert.ok(!f.events.includes('create:mentions'));assert.equal(f.rules.size,2);
});
test('journal failure prevents a native mutation and private alert checks fail closed',async()=>{
  const f=fixture(),execute=f.db.execute;
  f.db.execute=async(sql,args)=>{
    if(sql.startsWith('INSERT INTO managed_automod_rules'))throw new Error('database unavailable');
    return execute(sql,args);
  };
  await assert.rejects(configureAutomod(f.guild,{profile:'balanced'},f.db),/database unavailable/);
  assert.equal(f.rules.size,0);
  const publicFixture=fixture();publicFixture.channel.permissionsFor=()=>({has:()=>true});
  await assert.rejects(configureAutomod(publicFixture.guild,{profile:'strict'},publicFixture.db),/hidden from/);
  assert.equal(publicFixture.rules.size,0);
});
test('unsupported APIs and missing Manage Server do not claim successful setup',async()=>{
  const f=fixture();f.me.permissions.has=()=>false;
  await assert.rejects(configureAutomod(f.guild,{profile:'balanced'},f.db),/Manage Server/);
  const g=fixture();delete g.guild.autoModerationRules;
  await assert.rejects(configureAutomod(g.guild,{profile:'balanced'},g.db),/unavailable/);
});
test('status reports verified rule IDs and disable touches only recorded owned rules',async()=>{
  const f=fixture();await configureAutomod(f.guild,{profile:'balanced'},f.db);
  const untracked=f.actual({...buildAutomodPlan({profile:'strict',alertChannelId:alertId})[2].options,name:'existing language'});
  f.rules.set(untracked.id,untracked);
  assert.match(await automodStatus(f.guild,f.db),/definition verified/);
  await disableAutomod(f.guild,f.db);
  assert.equal(f.rules.get(untracked.id).enabled,true);
  assert.ok([...f.rows.values()].every(r=>r.status==='disabled'));
});
test('only the owner can mutate; managers status uses a priority shared guild lock',async()=>{
  for(const sub of ['setup','disable']) {
    let reply,locked=false;
    const guild={id:'123456789012345678',ownerId:'223456789012345678',fetch:async()=>guild};
    const interaction={isChatInputCommand:()=>true,commandName:'automod',guild,guildId:guild.id,
      memberPermissions:{has:()=>true},user:{id:'423456789012345678'},deferReply:async()=>{},editReply:async text=>{reply=text;},
      options:{getSubcommand:()=>sub,getBoolean:()=>true}};
    assert.equal(await handleAutomodCommand(interaction,{withGuildLock:async()=>{locked=true;}}),true);
    assert.match(typeof reply==='string'?reply:reply.content,/Only the (?:actual|current) server owner/);assert.equal(locked,false);
  }
  const f=fixture();let priority;
  const status={isChatInputCommand:()=>true,commandName:'automod',guild:f.guild,guildId:f.guild.id,
    memberPermissions:{has:()=>true},user:{id:'manager'},deferReply:async()=>{},editReply:async()=>{},
    options:{getSubcommand:()=>'status'}};
  await handleAutomodCommand(status,{withGuildLock:async(id,callback,options)=>{priority=options.priority;return callback(f.db);}});
  assert.equal(priority,50);
  assert.equal(await handleAutomodCommand({isChatInputCommand:()=>false}),false);
});

function commandFixture(sub='setup') {
  const f=fixture(),ownerId='223456789012345678',otherId='423456789012345678';
  const state={ownerId,fetches:0,locks:0,confirm:true,manager:false,replies:[],beforeLock:null,failFetch:false};
  f.guild.ownerId=otherId;
  f.guild.fetch=async()=>{
    state.fetches++;
    if(state.failFetch)throw new Error('Owner lookup unavailable');
    return {...f.guild,ownerId:state.ownerId};
  };
  const interaction={isChatInputCommand:()=>true,commandName:'automod',guild:f.guild,guildId:f.guild.id,
    user:{id:ownerId},memberPermissions:{has:()=>state.manager},deferReply:async()=>{},
    editReply:async value=>state.replies.push(value),options:{getSubcommand:()=>sub,
      getBoolean:()=>state.confirm,getString:name=>name==='profile'?'balanced':null}};
  const services={withGuildLock:async(id,callback,options)=>{
    assert.equal(id,f.guild.id);assert.equal(options.priority,50);state.locks++;
    if(state.beforeLock)state.beforeLock();
    return callback(f.db);
  }};
  const text=()=>state.replies.map(value=>typeof value==='string'?value:value.content).join('\n');
  return {...f,state,interaction,services,text,ownerId,otherId};
}

test('fresh AutoMod ownership authorizes the current owner despite stale cache and missing manager bits',async()=>{
  const f=commandFixture();
  assert.equal(await handleAutomodCommand(f.interaction,f.services),true);
  assert.equal(f.state.fetches,2);assert.equal(f.state.locks,1);assert.equal(f.rules.size,2);
  assert.ok(f.events.some(event=>event.startsWith('create:')));
  assert.deepEqual(f.state.replies.at(-1).allowedMentions,{parse:[]});
});

test('a cached former AutoMod owner is denied before queuing or changing native rules',async()=>{
  const f=commandFixture();f.guild.ownerId=f.ownerId;f.state.ownerId=f.otherId;f.state.manager=true;
  await handleAutomodCommand(f.interaction,f.services);
  assert.equal(f.state.fetches,1);assert.equal(f.state.locks,0);assert.equal(f.rules.size,0);
  assert.deepEqual(f.events,[]);assert.match(f.text(),/Only the (?:actual|current) server owner/);
});

test('an ownership transfer while AutoMod waits for the lock blocks native mutation',async()=>{
  const f=commandFixture();f.state.beforeLock=()=>{f.state.ownerId=f.otherId;};
  await handleAutomodCommand(f.interaction,f.services);
  assert.equal(f.state.fetches,2);assert.equal(f.state.locks,1);assert.equal(f.rules.size,0);
  assert.deepEqual(f.events,[]);assert.match(f.text(),/Only the (?:actual|current) server owner/);
});

test('unconfirmed AutoMod setup and failed owner lookup cannot perform native changes',async()=>{
  for(const kind of ['unconfirmed','lookup-failed']) {
    const f=commandFixture();
    if(kind==='unconfirmed')f.state.confirm=false;else f.state.failFetch=true;
    await handleAutomodCommand(f.interaction,f.services);
    assert.equal(f.state.fetches,1);assert.equal(f.state.locks,0);assert.equal(f.rules.size,0);
    assert.deepEqual(f.events,[]);
    assert.match(f.text(),kind==='unconfirmed'?/No native rules changed/:/Could not verify server ownership with Discord/);
  }
});

test('a fresh owner may inspect AutoMod without manager bits while managers retain read-only access',async()=>{
  const f=commandFixture('status');await handleAutomodCommand(f.interaction,f.services);
  assert.equal(f.state.fetches,2);assert.equal(f.state.locks,1);assert.deepEqual(f.events,[]);
  assert.doesNotMatch(f.text(),/Only the actual server owner|needs review/);
});
test('command requires confirmation for mutation and defaults mode to observe',()=>{
  const json=automodCommand.toJSON();
  for(const sub of json.options.filter(s=>s.name!=='status')) assert.equal(sub.options.find(o=>o.name==='confirm').required,true);
  assert.ok(!json.options.find(s=>s.name==='setup').options.find(o=>o.name==='mode').required);
});
