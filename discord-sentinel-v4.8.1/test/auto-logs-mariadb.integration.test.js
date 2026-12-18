import test from 'node:test';
import assert from 'node:assert/strict';
import mysql from 'mysql2/promise';
import {AuditLogEvent,ChannelType,Client,Guild,GuildAuditLogsEntry,PermissionFlagsBits as P,Routes} from 'discord.js';
import {runMigrations} from '../src/migrate.js';
import {getPool,closePool} from '../src/db.js';
import {DEFAULT_POLICY} from '../src/core/defense-policy.js';
import {createGuildLock} from '../src/defense-lock.js';
import {autoCreateLogChannels,DEFAULT_LOG_CHANNELS,privateManagedLog} from '../src/alerts/auto-channels.js';
import {createAutoLogSetup} from '../src/alerts/auto-log-setup.js';
import {deliverSecurityAlert} from '../src/alerts/dispatcher.js';
import {handleAuditEntry,processDefenseSignal} from '../src/discord/defense.js';

const gid='1844567890123456789',bot='1854567890123456789',owner='1864567890123456789';
const botRole='1874567890123456789',foreign='1884567890123456789';
const snowflake=(at,serial)=>(((BigInt(at)-1420070400000n)<<22n)|BigInt(serial)).toString();
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;

// A local SDK transport replaces every Discord request. This suite tests real
// managers, SQL plans/routes and the audit-before-REST-receipt race; it cannot
// create a real Discord channel or publish a real log message.
test('MariaDB and SDK automatic logs create private channels once and corroborate early own audits',
  {skip:process.env.SENTINEL_MARIADB_TEST!=='1'},async t=>{
  const options={host:'127.0.0.1',port:Number(process.env.MARIADB_TEST_PORT||33317),
    user:process.env.MARIADB_TEST_USER||'root',password:process.env.MARIADB_TEST_PASSWORD||'',
    database:'sentinel_test',supportBigNumbers:true,bigNumberStrings:true};
  const db=await mysql.createConnection(options),observer=await mysql.createConnection(options);
  const mysqlUser=`sentinel_logs_it_${process.pid}`;
  const env={NODE_ENV:'development',PUBLIC_BASE_URL:'http://localhost:3000',WEB_PORT:'3000',
    DISCORD_TOKEN:'local-log-sdk-fixture',DISCORD_APPLICATION_ID:bot,DISCORD_OAUTH_CLIENT_SECRET:'local-oauth-fixture',
    TURNSTILE_SITE_KEY:'1x00000000000000000000AA',TURNSTILE_SECRET_KEY:'1x0000000000000000000000000000000AA',
    MYSQL_HOST:options.host,MYSQL_PORT:String(options.port),MYSQL_USER:mysqlUser,MYSQL_PASSWORD:'local-log-test-only',
    MYSQL_DATABASE:'sentinel_test',MYSQL_SSL:'false',TOKEN_LEAK_GUARD:'false',RECOVERY_ENABLED:'false'};
  const prior=Object.fromEntries(Object.keys(env).map(key=>[key,process.env[key]]));
  let createdUser=false,pool;
  async function cleanup() {
    for(const table of ['guild_alert_channels','guild_log_channels','guild_log_channel_plans',
      'defense_actions','defense_bot_actions','defense_incidents','defense_events','defense_guilds','security_events','guild_security'])
      await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[gid]);
  }
  async function fixture({earlyAudits=true}={}) {
    await cleanup();
    await db.execute('INSERT INTO defense_guilds (guild_id,policy,hold,updated_ms) VALUES (?,?,0,?)',
      [gid,JSON.stringify({...DEFAULT_POLICY,mode:'enforce'}),Date.now()]);
    const client=new Client({intents:[]});
    client.user=client.users._add({id:bot,username:'Spectrum Security local logs',discriminator:'0',bot:true});
    client.isReady=()=>true;
    const role=(id,name,permissions,position)=>({id,name,permissions:String(permissions),position,color:0,
      hoist:false,managed:false,mentionable:false});
    const roles=[role(gid,'@everyone',P.ViewChannel|P.SendMessages|P.ReadMessageHistory,0),
      role(botRole,'Spectrum Security',P.ManageChannels|P.ViewChannel|P.SendMessages|P.ReadMessageHistory|P.ViewAuditLog,20),
      role(foreign,'Untrusted role',0n,1)];
    const guild=new Guild(client,{id:gid,name:'Local auto-log fixture',owner_id:owner,roles,features:[],emojis:[],stickers:[]});
    client.guilds.cache.set(gid,guild);
    assert.equal(client.users.cache.has(owner),false,'owner need not be cached for overwrite serialization');
    const state={channels:new Map(),posts:[],messages:[],audits:[],notifications:[],serial:0,waits:0,createError:null};
    const lock=createGuildLock({getPool:()=>pool,maxActive:4});
    const services={getPool:()=>pool,withGuildLock:lock,log:()=>{}};
    function entry(id,target,reason) {
      return new GuildAuditLogsEntry(guild,{id,user_id:bot,target_id:target,action_type:AuditLogEvent.ChannelCreate,
        changes:[{key:'name',new:'local fixture channel'}],reason});
    }
    async function dispatchAudit(item,waitForReceipt) {
      return handleAuditEntry(item,guild,{getPool:()=>pool,withGuildLock:lock,
        ...(waitForReceipt?{waitForReceipt}:{}),
        processDefenseSignal:(g,event,connection)=>processDefenseSignal(g,event,connection,
          {notifyDefense:async(...args)=>state.notifications.push(args)})});
    }
    client.rest.get=async path=>{
      if(path===Routes.guild(gid))return {id:gid,name:guild.name,owner_id:owner};
      if(path===Routes.guildRoles(gid))return roles;
      if(path===Routes.guildMember(gid,bot))return {user:{id:bot,username:'Spectrum Security local logs',discriminator:'0',bot:true},
        roles:[botRole],joined_at:'2026-01-01T00:00:00.000Z',deaf:false,mute:false,flags:0};
      const channel=[...state.channels.values()].find(value=>path===Routes.channel(value.id));
      if(channel)return structuredClone(channel);
      throw new Error(`Unexpected local auto-log SDK GET ${path}`);
    };
    client.rest.post=async(path,request)=>{
      if(path===Routes.guildChannels(gid)) {
        const match=/^Spectrum Security log setup ([0-9a-f-]{36}) (__parent|[a-z]+)$/.exec(request.reason);assert.ok(match);
        const [[plan]]=await observer.execute('SELECT * FROM guild_log_channel_plans WHERE guild_id=? AND id=?',[gid,match[1]]);
        assert.equal(plan?.status,'running');assert.equal(plan.category,match[2]);assert.equal(plan.owner_id,owner);
        const [[journal]]=await observer.execute(`SELECT details FROM security_events WHERE guild_id=? AND event_type='log_channel_planned'
          AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.planId'))=?`,[gid,plan.id]);
        assert.equal(parse(journal.details).category,plan.category);
        const overwrites=request.body.permission_overwrites;
        assert.equal(overwrites.length,3);
        assert.equal(overwrites.find(row=>row.id===gid).type,0);
        for(const id of [bot,owner])assert.equal(overwrites.find(row=>row.id===id).type,1);
        assert.ok((BigInt(overwrites.find(row=>row.id===gid).deny)&P.ViewChannel)!==0n);
        const id=snowflake(Date.now(),++state.serial),data={id,guild_id:gid,type:request.body.type,
          name:request.body.name,parent_id:request.body.parent_id||null,topic:request.body.topic||null,
          permission_overwrites:structuredClone(overwrites),position:0,nsfw:false,rate_limit_per_user:0};
        state.channels.set(id,data);state.posts.push({path,request,id});
        if(earlyAudits) {
          let reachedPoll;
          const firstPoll=new Promise(resolve=>{reachedPoll=resolve;});
          const audit=entry(snowflake(Date.now(),1000+state.serial),id,request.reason);
          const promise=dispatchAudit(audit,async milliseconds=>{
            state.waits++;reachedPoll();await new Promise(resolve=>setTimeout(resolve,milliseconds));
          });
          promise.catch(()=>{reachedPoll();});state.audits.push(promise);
          // Deliberately observe the committed running plan before returning
          // REST data. Waiting for the whole audit here would be a deadlock.
          await firstPoll;
        }
        if(state.createError)throw state.createError;
        return structuredClone(data);
      }
      const channel=[...state.channels.values()].find(value=>path===Routes.channelMessages(value.id));
      if(channel) {
        state.messages.push({path,request});const id=snowflake(Date.now(),2000+state.messages.length);
        return {id,channel_id:channel.id,guild_id:gid,type:0,content:request.body.content,
          author:{id:bot,username:'Spectrum Security local logs',discriminator:'0',bot:true},
          timestamp:new Date().toISOString(),attachments:[],embeds:[],mentions:[],mention_roles:[],mention_everyone:false,
          pinned:false,tts:false,flags:0,components:[]};
      }
      throw new Error(`Unexpected local auto-log SDK POST ${path}`);
    };
    return {state,guild,client,services,dispatchAudit,entry,run:()=>autoCreateLogChannels(guild,owner,services),
      close:async()=>{await Promise.all(state.audits);client.destroy();}};
  }
  try {
    await runMigrations(db);
    await db.query("CREATE USER ?@'%' IDENTIFIED BY ?",[mysqlUser,'local-log-test-only']);createdUser=true;
    await db.query("GRANT SELECT,INSERT,UPDATE,DELETE ON sentinel_test.* TO ?@'%'",[mysqlUser]);
    Object.assign(process.env,env);pool=getPool();await pool.query('SELECT 1');
    await t.test('startup discovery creates all ten private logs before gate setup, coalesces repeats and ignores exact early own audits',async()=>{
      const f=await fixture();
      try {
        // A stale cached owner cannot change the actual freshly fetched owner.
        f.guild.ownerId=foreign;
        const setup=createAutoLogSetup(f.client,{autoCreateLogChannels:(g,requestedBy)=>{
          assert.equal(requestedBy,owner);return autoCreateLogChannels(g,requestedBy,f.services);
        },log:()=>{}});
        assert.equal(setup.enqueue(gid),true);assert.equal(setup.enqueue(gid),true);await setup.whenIdle();
        await Promise.all(f.state.audits);
        assert.equal(f.state.posts.length,11);assert.ok(f.state.waits>=11);
        assert.equal(setup.enqueue(gid),true);await setup.whenIdle();setup.stop();
        assert.equal(f.state.posts.length,11,'repeated startup cannot create duplicate channels');
        const [saved]=await db.execute('SELECT * FROM guild_log_channels WHERE guild_id=?',[gid]);
        assert.equal(saved.length,10);assert.deepEqual(new Set(saved.map(row=>row.category)),new Set(DEFAULT_LOG_CHANNELS.map(row=>row.category)));
        const [[gate]]=await db.execute('SELECT COUNT(*) AS total FROM guild_security WHERE guild_id=?',[gid]);assert.equal(Number(gate.total),0);
        const [plans]=await db.execute('SELECT * FROM guild_log_channel_plans WHERE guild_id=?',[gid]);assert.equal(plans.length,11);
        assert.ok(plans.every(row=>row.status==='applied'&&row.owner_id===owner));
        const [routes]=await db.execute('SELECT * FROM guild_alert_channels WHERE guild_id=?',[gid]);assert.equal(routes.length,10);
        for(const savedChannel of saved) {
          const channel=await f.guild.channels.fetch(savedChannel.channel_id,{force:true});
          assert.equal(privateManagedLog(channel,f.guild,bot),true);
          assert.equal(channel.permissionsFor(f.guild.roles.everyone).has(P.ViewChannel),false);
        }
        const [[events]]=await db.execute('SELECT COUNT(*) AS total FROM defense_events WHERE guild_id=?',[gid]);assert.equal(Number(events.total),0);
        const [[incidents]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=?',[gid]);assert.equal(Number(incidents.total),0);
        const [[defense]]=await db.execute('SELECT hold FROM defense_guilds WHERE guild_id=?',[gid]);assert.equal(Number(defense.hold),0);
        assert.deepEqual(f.state.notifications,[]);
      } finally {await f.close();}
    });
    await t.test('actual SDK delivery fails closed for changed managed privacy, and a copied creation reason cannot suppress a different target',async subtest=>{
      subtest.mock.method(console,'log',()=>{});
      const f=await fixture();
      try {
        assert.deepEqual((await f.run()).errors,[]);await Promise.all(f.state.audits);
        const [[saved]]=await db.execute("SELECT * FROM guild_log_channels WHERE guild_id=? AND category='ban'",[gid]);
        const first=await deliverSecurityAlert(f.guild,'ban','Known private ban event');assert.equal(first.sent,1);
        assert.deepEqual(f.state.messages[0].request.body.allowed_mentions,{parse:[],replied_user:false});
        const raw=f.state.channels.get(saved.channel_id);
        raw.permission_overwrites.push({id:foreign,type:0,allow:String(P.ViewChannel),deny:'0'});
        const changed=await deliverSecurityAlert(f.guild,'ban','Must not leak');assert.equal(changed.sent,0);assert.equal(changed.failed,1);
        assert.equal(f.state.messages.length,1);
        const receipt=f.state.posts.find(row=>row.id===saved.channel_id),target=snowflake(Date.now(),4000);
        await f.dispatchAudit(f.entry(snowflake(Date.now(),4001),target,receipt.request.reason));
        const [[events]]=await db.execute('SELECT COUNT(*) AS total FROM defense_events WHERE guild_id=?',[gid]);
        assert.equal(Number(events.total),1,'the copied reason cannot exempt another created channel');
      } finally {await f.close();}
    });
    await t.test('a lost actual SDK creation response leaves review and cannot be replayed by another setup attempt',async()=>{
      const f=await fixture({earlyAudits:false});f.state.createError=Object.assign(new Error('Local transport response lost'),{code:'ECONNRESET'});
      try {
        const first=await f.run();assert.equal(first.errors.length,1);assert.equal(f.state.posts.length,1);
        const [[plan]]=await db.execute("SELECT * FROM guild_log_channel_plans WHERE guild_id=? AND category='__parent'",[gid]);assert.equal(plan.status,'review');
        const second=await f.run();assert.match(second.errors[0],/review/);assert.equal(f.state.posts.length,1);
        const [[saved]]=await db.execute('SELECT COUNT(*) AS total FROM guild_log_channels WHERE guild_id=?',[gid]);assert.equal(Number(saved.total),0);
      } finally {await f.close();}
    });
  } finally {
    await closePool();
    if(createdUser)await db.query("DROP USER IF EXISTS ?@'%'",[mysqlUser]);
    for(const [key,value] of Object.entries(prior)){if(value===undefined)delete process.env[key];else process.env[key]=value;}
    try {await cleanup();}finally{await db.end();await observer.end();}
  }
});
