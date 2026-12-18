import test from 'node:test';
import assert from 'node:assert/strict';
import {MessageFlags} from 'discord.js';
import {handleRecoveryCommand,recoveryCommand,downloadEncryptedSnapshot} from '../src/discord/recovery-commands.js';
import {buildConfig} from '../src/config.js';

const guildId='123456789012345678',ownerId='223456789012345678',managerId='323456789012345678';
const uuid='11111111-1111-4111-8111-111111111111';
const keyring={activeKeyId:'v1',keys:new Map([['v1',Buffer.alloc(32,19)]])};
function fixture(sub='status',{enabled=true,userId=ownerId,ownerAfterFetch=ownerId,values={}}={}) {
  const state={locks:0,fetches:0,dbCalls:0,configs:0,deferred:[],replies:[]};
  const guild={id:guildId,ownerId,fetch:async()=>{state.fetches++;return {...guild,ownerId:ownerAfterFetch};}};
  const interaction={isChatInputCommand:()=>true,commandName:'recovery',guild,guildId,user:{id:userId},
    memberPermissions:{has:()=>true},options:{getSubcommand:()=>sub,
      getString:name=>values[name]??null,getInteger:name=>values[name]??null,
      getBoolean:name=>values[name]??null,getAttachment:name=>values[name]??null},
    deferReply:async value=>state.deferred.push(value),editReply:async value=>state.replies.push(value)};
  const services={loadConfig:()=>{state.configs++;return {recoveryEnabled:enabled,recoveryKeys:keyring};},
    withGuildLock:async(id,callback)=>{assert.equal(id,guildId);state.locks++;return callback({execute:async()=>{state.dbCalls++;throw new Error('Unexpected database access');}});}};
  const text=()=>state.replies.map(value=>typeof value==='string'?value:value.content).join('\n');
  return {interaction,services,state,guild,text};
}

test('unrelated interactions remain available for their own command handlers',async()=>{
  for(const patch of [{commandName:'defense'},{isChatInputCommand:()=>false}]) {
    const f=fixture();Object.assign(f.interaction,patch);
    assert.equal(await handleRecoveryCommand(f.interaction,f.services),false);assert.equal(f.state.deferred.length,0);
  }
});
test('direct messages and managers cannot inspect or change owner-only recovery',async()=>{
  for(const type of ['dm','manager']) {
    const f=fixture('status',{userId:type==='manager'?managerId:ownerId});
    if(type==='dm')f.interaction.guild=null;
    assert.equal(await handleRecoveryCommand(f.interaction,f.services),true);
    assert.equal(f.state.deferred[0].flags,MessageFlags.Ephemeral);
    assert.match(f.text(),/(?:actual|current) server owner/);assert.equal(f.state.configs,0);assert.equal(f.state.locks,0);
  }
});
test('an ownership transfer detected by the fresh guild lookup stops all recovery access',async()=>{
  const f=fixture('status',{ownerAfterFetch:managerId});
  assert.equal(await handleRecoveryCommand(f.interaction,f.services),true);
  assert.equal(f.state.fetches,1);assert.equal(f.state.configs,0);assert.equal(f.state.locks,0);
  assert.match(f.text(),/current server owner/);
});
test('fresh actual ownership allows recovery despite a stale cached owner',async()=>{
  const f=fixture('status',{enabled:false});f.guild.ownerId=managerId;
  await handleRecoveryCommand(f.interaction,f.services);
  assert.match(f.text(),/Enabled: false/);assert.equal(f.state.locks,1);
  assert.equal(f.state.fetches,2);assert.deepEqual(f.state.replies[0].allowedMentions,{parse:[]});
});
test('confirmation false cannot enter mutation, download or locking paths',async()=>{
  for(const sub of ['execute','reconcile','cancel','delete']) {
    const f=fixture(sub,{values:{confirm:false,plan_id:'invalid',id:'invalid'}});
    await handleRecoveryCommand(f.interaction,f.services);
    assert.match(f.text(),/No changes made/);assert.equal(f.state.locks,0);assert.equal(f.state.dbCalls,0);
    // A read-only owner lookup is allowed before examining confirmation.
    assert.equal(f.state.fetches,1);
  }
});
test('disabled recovery blocks snapshot, import, export, planning and execution before accessing data',async t=>{
  let fetched=0;t.mock.method(globalThis,'fetch',async()=>{fetched++;throw new Error('No network permitted');});
  for(const sub of ['snapshot','import','export','plan','execute','reconcile','delete','cancel','inspect','report']) {
    const f=fixture(sub,{enabled:false,values:{confirm:true,plan_id:uuid,id:uuid,snapshot_id:uuid,
      file:{url:'https://cdn.discordapp.com/attachments/1/test.json',size:1}}});
    Object.defineProperty(f.guild,'roles',{get(){throw new Error('Snapshot capture must not be reached');}});
    await handleRecoveryCommand(f.interaction,f.services);
    assert.match(f.text(),/Recovery is disabled/);assert.equal(f.state.locks,0);assert.equal(f.state.dbCalls,0);
  }
  assert.equal(fetched,0);
});
test('status remains owner-only and accurately states that Phase 5 is excluded',async()=>{
  const f=fixture('status',{enabled:false});
  await handleRecoveryCommand(f.interaction,f.services);
  assert.equal(f.state.locks,1);assert.equal(f.state.fetches,2);assert.equal(f.state.dbCalls,0);
  assert.match(f.text(),/Enabled: false/);assert.match(f.text(),/Phase5 dashboard\/platform is not included/);
  assert.deepEqual(f.state.replies[0].allowedMentions,{parse:[]});
});
test('malformed recovery UUIDs stop before storage or restoration API access',async()=>{
  for(const sub of ['export','inspect','report','delete','cancel','execute','reconcile']) {
    const f=fixture(sub,{values:{confirm:true,plan_id:'../../../unsafe',id:'not-a-uuid',action_id:uuid,target_id:guildId}});
    await handleRecoveryCommand(f.interaction,f.services);
    assert.match(f.text(),/valid recovery UUID/);assert.equal(f.state.dbCalls,0);
  }
});
test('recovery command failures redact configured credentials from private replies',async()=>{
  const f=fixture(),previous=process.env.DISCORD_TOKEN;process.env.DISCORD_TOKEN='local-test-token-private';
  f.services.loadConfig=()=>{throw new Error('Configuration failure local-test-token-private');};
  try {await handleRecoveryCommand(f.interaction,f.services);}
  finally {if(previous===undefined)delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=previous;}
  assert.ok(!f.text().includes('local-test-token-private'));assert.match(f.text(),/Recovery stopped safely/);
});

test('command registration exposes explicit risk approvals and bounded recovery operations',()=>{
  const definition=recoveryCommand.toJSON(),byName=new Map(definition.options.map(option=>[option.name,option]));
  for(const sub of ['execute','reconcile','cancel','delete']) assert.equal(byName.get(sub).options.find(option=>option.name==='confirm').required,true);
  const plan=byName.get('plan');
  for(const flag of ['allow_privileged','allow_members','allow_downgrade']) assert.equal(plan.options.find(option=>option.name===flag).type,5);
  assert.equal(plan.options.find(option=>option.name==='snapshot_id').required,true);
  assert.equal(plan.options.find(option=>option.name==='ids').max_length,1200);
  assert.equal(byName.get('execute').options.find(option=>option.name==='limit').max_value,10);
  assert.equal(byName.get('timeline').options.find(option=>option.name==='hours').max_value,720);
  assert.equal(byName.has('dashboard'),false);
});

const validAttachment={url:'https://cdn.discordapp.com/attachments/123/456/backup.json?ex=signature',size:5};
const response=(parts,{length='5',ok=true}={})=>({ok,headers:new Headers({'content-length':length}),body:(async function*(){for(const part of parts)yield part;})()});
test('snapshot download permits only Discord attachment CDN origins and safe HTTPS URLs',async()=>{
  let calls=0;
  const fake=async()=>{calls++;return response([Buffer.from('hello')]);};
  for(const url of ['http://cdn.discordapp.com/attachments/a','https://localhost/attachments/a',
    'https://cdn.discordapp.com.evil.test/attachments/a','https://user:secret@cdn.discordapp.com/attachments/a',
    'https://cdn.discordapp.com:444/attachments/a','https://cdn.discordapp.com/not-attachments/a',
    'https://cdn.discordapp.com/attachments/a/../../secret','file:///attachments/a','not a URL'])
    await assert.rejects(downloadEncryptedSnapshot({...validAttachment,url},fake));
  for(const size of [0,-1,1.5,NaN,12*1024*1024+1,'5',undefined])
    await assert.rejects(downloadEncryptedSnapshot({...validAttachment,size},fake));
  assert.equal(calls,0);
});
test('download uses redirect:error and never follows a CDN redirect to another origin',async()=>{
  let calls=0;
  await assert.rejects(downloadEncryptedSnapshot(validAttachment,async(url,options)=>{
    calls++;assert.equal(options.redirect,'error');assert.ok(options.signal instanceof AbortSignal);
    assert.equal(new URL(url).hostname,'cdn.discordapp.com');
    throw new TypeError('Redirect mode is set to error');
  }),/Redirect/);
  assert.equal(calls,1);
  await assert.rejects(downloadEncryptedSnapshot(validAttachment,async()=>response([],{ok:false})),/could not be downloaded/);
});
test('streaming downloads are bounded even when attachment metadata and content length lie',async()=>{
  await assert.rejects(downloadEncryptedSnapshot(validAttachment,async()=>response([],{length:String(12*1024*1024+1)})),/size limit/);
  let cancelled=false;
  await assert.rejects(downloadEncryptedSnapshot({...validAttachment,size:1},async()=>({ok:true,headers:new Headers(),body:(async function*(){
    try {for(let index=0;index<13;index++)yield Buffer.alloc(1024*1024);}finally {cancelled=true;}
  })()})),/size limit/);
  assert.equal(cancelled,true);
});
test('allowed regular and ephemeral CDN attachments download without exposing credentials to other hosts',async()=>{
  for(const url of [validAttachment.url,'https://media.discordapp.net/attachments/a/b/backup.json',
    'https://cdn.discordapp.com:443/ephemeral-attachments/a/b/backup.json']) {
    const data=await downloadEncryptedSnapshot({...validAttachment,url},async(actual,options)=>{
      assert.equal(actual,new URL(url).toString());assert.equal(options.redirect,'error');
      return response([Buffer.from('he'),new Uint8Array(Buffer.from('llo'))]);
    });
    assert.equal(data.toString(),'hello');
  }
});
test('recovery key configuration is opt-in and cannot silently enable without a valid keyring',()=>{
  const base={NODE_ENV:'development',PUBLIC_BASE_URL:'http://localhost:3000',DISCORD_TOKEN:'dummy-bot-credential',
    DISCORD_APPLICATION_ID:guildId,DISCORD_OAUTH_CLIENT_SECRET:'dummy-oauth-credential',
    TURNSTILE_SITE_KEY:'1x00000000000000000000AA',TURNSTILE_SECRET_KEY:'1x0000000000000000000000000000000AA',
    MYSQL_HOST:'127.0.0.1',MYSQL_USER:'sentinel',MYSQL_PASSWORD:'dummy-db-password',MYSQL_DATABASE:'sentinel'};
  assert.equal(buildConfig({...base,RECOVERY_KEYS_JSON:'invalid ignored while disabled'}).recoveryEnabled,false);
  assert.equal(buildConfig(base).recoveryKeys,null);
  assert.throws(()=>buildConfig({...base,RECOVERY_ENABLED:'treu'}),/true or false/);
  assert.throws(()=>buildConfig({...base,RECOVERY_ENABLED:'true'}),/key configuration is invalid/);
  const value=JSON.stringify({activeKeyId:'v1',keys:{v1:Buffer.alloc(32,19).toString('base64')}});
  const enabled=buildConfig({...base,RECOVERY_ENABLED:'true',RECOVERY_KEYS_JSON:value});
  assert.equal(enabled.recoveryEnabled,true);assert.equal(enabled.recoveryKeys.activeKeyId,'v1');
});
