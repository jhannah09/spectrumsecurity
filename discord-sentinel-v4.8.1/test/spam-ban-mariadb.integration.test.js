import test from 'node:test';
import assert from 'node:assert/strict';
import mysql from 'mysql2/promise';
import {ChannelType,Client,Guild,Message,PermissionFlagsBits as P,Routes} from 'discord.js';
import {runMigrations} from '../src/migrate.js';
import {DEFAULT_POLICY} from '../src/core/defense-policy.js';
import {createGuildLock} from '../src/defense-lock.js';
import {createBotSpamMonitor} from '../src/security/bot-spam.js';

const gid='1754567890123456789',bot='1764567890123456789',owner='1774567890123456789';
const actor='1784567890123456789',botRole='1794567890123456789',actorRole='1804567890123456789';
const channelId='1814567890123456789';
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;

// Real MariaDB and installed SDK/Gateway models; only Discord's transport is
// replaced. This suite cannot send a live request, create an account or ban a
// real member. Fixtures are isolated to the synthetic guild above.
test('MariaDB and SDK explicit spam bans preserve owner policy, durable intent and restart barriers',
  {skip:process.env.SENTINEL_MARIADB_TEST!=='1'},async t=>{
  const options={host:'127.0.0.1',port:Number(process.env.MARIADB_TEST_PORT||33317),
    user:process.env.MARIADB_TEST_USER||'root',password:process.env.MARIADB_TEST_PASSWORD||'',
    database:'sentinel_test',supportBigNumbers:true,bigNumberStrings:true};
  const db=await mysql.createConnection(options),observer=await mysql.createConnection(options);
  async function cleanup() {
    for(const table of ['defense_bot_actions','defense_actions','defense_incidents','defense_events','defense_guilds','security_events','guild_security'])
      await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[gid]);
  }
  async function fixture({accountIsBot=true,staff=false,banPermission=true,scoreThreshold=60,scoreWindowSeconds=60}={}) {
    await cleanup();
    await db.execute('INSERT INTO defense_guilds (guild_id,policy,hold,updated_ms) VALUES (?,?,0,?)',
      [gid,JSON.stringify({...DEFAULT_POLICY,mode:'observe',banAttackingBots:false,banUserAttackers:false}),Date.now()]);
    await db.execute(`INSERT INTO guild_security
      (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id,spam_enabled,spam_threshold,spam_window_seconds,spam_action,
        spam_score_threshold,spam_score_window_seconds)
      VALUES (?,1,?,?,?,1,5,8,'ban',?,?)`,[gid,'1824567890123456789','1834567890123456789',channelId,scoreThreshold,scoreWindowSeconds]);
    const client=new Client({intents:[]});
    client.user=client.users._add({id:bot,username:'Spectrum Security local fixture',discriminator:'0',bot:true});
    const role=(id,name,permissions,position)=>({id,name,permissions:String(permissions),position,color:0,hoist:false,managed:false,mentionable:false});
    const roles=[role(gid,'@everyone',0n,0),role(botRole,'Spectrum Security',P.ViewAuditLog|P.ManageRoles|(banPermission?P.BanMembers:0n),20),
      role(actorRole,'Spam fixture',accountIsBot||staff?P.Administrator:P.ViewChannel|P.SendMessages,10)];
    const guild=new Guild(client,{id:gid,name:'Local explicit-spam fixture',owner_id:owner,roles,features:[],emojis:[],stickers:[]});
    client.guilds.cache.set(gid,guild);
    const channel=client.channels._add({id:channelId,guild_id:gid,type:ChannelType.GuildText,name:'local-only-spam-fixture',position:0,permission_overwrites:[]},guild);
    const state={puts:[],notifications:[],banned:false,putError:null,serial:0,revokeOnPlanned:false,revoked:false,confirms:0,
      expectedEvidenceCount:5,lastBanEvidence:null,dropPermissionOnIncident:false,permissionDropped:false};
    const joinedAt=new Date(Date.now()-86400_000).toISOString();
    const memberData=id=>({user:{id,username:id===bot?'Spectrum Security':'Local spam actor',discriminator:'0',bot:id===bot||accountIsBot},
      roles:[id===bot?botRole:actorRole],joined_at:joinedAt,deaf:false,mute:false,flags:0});
    client.rest.get=async path=>{
      if(path===Routes.guild(gid))return {id:gid,name:guild.name,owner_id:owner};
      if(path===Routes.guildRoles(gid)) {
        if(state.dropPermissionOnIncident&&!state.permissionDropped) {
          const [[incident]]=await observer.execute('SELECT id FROM defense_incidents WHERE guild_id=? LIMIT 1',[gid]);
          const [[action]]=await observer.execute('SELECT id FROM defense_bot_actions WHERE guild_id=? LIMIT 1',[gid]);
          if(incident&&!action) {
            state.originalSentinelPermissions=roles[1].permissions;
            roles[1].permissions=String(P.ViewAuditLog|P.ManageRoles);state.permissionDropped=true;
          }
        }
        if(state.revokeOnPlanned&&!state.revoked) {
          const [[planned]]=await observer.execute("SELECT id FROM defense_bot_actions WHERE guild_id=? AND status='planned' LIMIT 1",[gid]);
          if(planned){await observer.execute("UPDATE guild_security SET spam_action='log' WHERE guild_id=?",[gid]);state.revoked=true;}
        }
        return roles;
      }
      if(path===Routes.guildMember(gid,bot))return memberData(bot);
      if(path===Routes.guildMember(gid,actor)) {
        if(state.banned)throw Object.assign(new Error('Unknown Member'),{code:10007});
        return memberData(actor);
      }
      if(path===Routes.guildBan(gid,actor)&&state.banned){state.confirms++;return {reason:null,user:memberData(actor).user};}
      throw new Error(`Unexpected local SDK GET ${path}`);
    };
    client.rest.put=async(path,request)=>{
      assert.equal(path,Routes.guildBan(gid,actor));assert.deepEqual(request.body,{delete_message_seconds:0});
      const actionId=/^Spectrum Security confirmed bot ban ([0-9a-f-]{36})$/.exec(request.reason)?.[1];assert.ok(actionId);
      // This separate physical connection proves intent was COMMITTED before
      // the real SDK constructs its ban request, not just locally visible.
      const [[action]]=await observer.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND id=?',[gid,actionId]);
      assert.equal(action?.actor_id,actor);assert.equal(action.status,'running');
      const [[incident]]=await observer.execute('SELECT * FROM defense_incidents WHERE guild_id=? AND id=?',[gid,action.incident_id]);
      assert.equal(incident.rule_id,'spam.message-rate');assert.equal(incident.mode,'enforce');assert.equal(incident.actor_id,actor);
      const evidence=parse(incident.evidence);assert.equal(evidence.count,state.expectedEvidenceCount);
      assert.equal(new Set(evidence.messageIds).size,state.expectedEvidenceCount);
      assert.ok(evidence.score>=scoreThreshold);state.lastBanEvidence=evidence;
      assert.equal(evidence.membershipMs,Date.parse(joinedAt));
      const [[planned]]=await observer.execute(`SELECT details FROM security_events WHERE guild_id=? AND event_type='attacking_bot_ban_planned'
        AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.actionId'))=?`,[gid,actionId]);
      assert.equal(parse(planned.details).incidentId,action.incident_id);assert.equal(parse(planned.details).deleteMessageSeconds,0);
      const [[policy]]=await observer.execute('SELECT policy,hold FROM defense_guilds WHERE guild_id=?',[gid]);
      assert.equal(parse(policy.policy).mode,'observe');assert.equal(parse(policy.policy).banUserAttackers,false);assert.equal(Number(policy.hold),0);
      state.puts.push({path,request});if(state.putError)throw state.putError;state.banned=true;
    };
    let pool,lock;
    async function reconnectPool() {
      if(pool)await pool.end();
      pool=mysql.createPool({...options,connectionLimit:2});lock=createGuildLock({getPool:()=>pool,maxActive:1});
    }
    await reconnectPool();
    function monitor() {
      return createBotSpamMonitor({
        guildConfig:async id=>{const [[row]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[id]);return row;},
        withGuildLock:async(id,callback,settings)=>{assert.equal(id,gid);assert.equal(settings.priority,40);return lock(id,callback,settings);},
        processDefenseSignal:async()=>{throw new Error('Explicit spam bans must not depend on the anti-nuke pipeline');},
        defenseConfig:async()=>{throw new Error('Explicit spam bans must not depend on defense mode or ban_users');},
        enqueueSpamCleanup:async()=>({status:'skipped',reason:'Cleanup is covered by its dedicated SDK/MariaDB suite'}),
        sendSecurityAlert:async(...args)=>{state.notifications.push(args);return {queued:true};},log:()=>{}
      });
    }
    function message() {
      const at=Date.now(),id=(((BigInt(at)-1420070400000n)<<22n)|BigInt(++state.serial)).toString();
      const {user,...member}=memberData(actor);
      const {message}=client.actions.MessageCreate.handle({id,channel_id:channelId,guild_id:gid,type:0,
        author:user,member,content:'',timestamp:new Date(at).toISOString(),attachments:[],embeds:[],mentions:[],mention_roles:[],
        mention_everyone:false,pinned:false,tts:false,flags:0,components:[]});
      assert.ok(message instanceof Message);assert.equal(message.channel,channel);assert.equal(message.member?.id,actor);
      assert.equal(message.author.bot,accountIsBot);
      Object.defineProperty(message,'content',{get(){throw new Error('Spam bans must not inspect Message Content');}});
      return message;
    }
    async function burst(instance=monitor()) {
      const results=[];
      for(let index=0;index<5;index++)results.push(await instance.onBotMessageSecurity(message()));
      return {results,result:results.at(-1)};
    }
    return {state,client,guild,roles,monitor,burst,reconnectPool,
      close:async()=>{client.destroy();await pool.end();}};
  }
  try {
    await runMigrations(db);
    await t.test('an Administrator bot is banned at the configured threshold while defense is observe and attacker bans are off',async()=>{
      const f=await fixture();
      try {
        const {result}=await f.burst();assert.equal(result.action,'ban');assert.equal(result.banOutcome.status,'applied');
        assert.equal(f.state.puts.length,1);assert.equal(f.state.confirms,1);assert.equal(f.state.notifications.length,1);
        const [[row]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);assert.equal(row.status,'applied');
        const [[evidence]]=await db.execute("SELECT COUNT(*) AS total FROM defense_events WHERE guild_id=?",[gid]);assert.equal(Number(evidence.total),0);
      } finally {await f.close();}
    });
    await t.test('the explicit spam-ban setting also authorizes ordinary nonstaff users without ban_users',async()=>{
      const f=await fixture({accountIsBot:false});
      try {const {result}=await f.burst();assert.equal(result.action,'ban');assert.equal(f.state.puts.length,1);assert.equal(f.state.banned,true);}
      finally {await f.close();}
    });
    await t.test('default spam score needs two distinct rate bursts before the SDK submits a confirmed ban',async subtest=>{
      const clock={at:Date.now()};subtest.mock.method(Date,'now',()=>clock.at);
      const f=await fixture({scoreThreshold:100});f.state.expectedEvidenceCount=10;
      try {
        const monitor=f.monitor();
        const first=await f.burst(monitor);
        assert.notEqual(first.result.action,'ban');assert.equal(f.state.puts.length,0);
        const [[before]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=?',[gid]);
        assert.equal(Number(before.total),0,'sub-threshold spam score cannot authorize an enforcement incident');
        clock.at+=1000;
        const second=await f.burst(monitor);
        assert.equal(second.result.action,'ban');assert.equal(second.result.banOutcome.status,'applied');
        assert.equal(f.state.puts.length,1);assert.equal(f.state.confirms,1);
        assert.equal(f.state.lastBanEvidence.count,10);assert.equal(f.state.lastBanEvidence.messageIds.length,10);
        assert.ok(f.state.lastBanEvidence.score>=100&&f.state.lastBanEvidence.score<=120);
        const [[policy]]=await db.execute('SELECT spam_score_threshold,spam_score_window_seconds FROM guild_security WHERE guild_id=?',[gid]);
        assert.equal(Number(policy.spam_score_threshold),100);assert.equal(Number(policy.spam_score_window_seconds),60);
      } finally {await f.close();}
    });
    await t.test('expired spam score cannot combine with a later burst to authorize a ban',async subtest=>{
      const clock={at:Date.now()};subtest.mock.method(Date,'now',()=>clock.at);
      const f=await fixture({scoreThreshold:100,scoreWindowSeconds:10});f.state.expectedEvidenceCount=10;
      try {
        const monitor=f.monitor();
        await f.burst(monitor);assert.equal(f.state.puts.length,0);
        clock.at+=10_001;
        const later=await f.burst(monitor);
        assert.notEqual(later.result.action,'ban');assert.equal(f.state.puts.length,0,'the old score is expired rather than reusable');
        const [[before]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=?',[gid]);
        assert.equal(Number(before.total),0);
        const currentStart=clock.at;
        const followup=await f.burst(monitor);
        assert.equal(followup.result.action,'ban');assert.equal(f.state.puts.length,1);
        assert.equal(f.state.lastBanEvidence.messageIds.length,10);
        assert.ok(f.state.lastBanEvidence.messageIds.every(id=>Number((BigInt(id)>>22n)+1420070400000n)>=currentStart));
        assert.ok(f.state.lastBanEvidence.score>=100);
      } finally {await f.close();}
    });
    await t.test('human Administrator staff remains exempt and cannot create a ban incident',async()=>{
      const f=await fixture({accountIsBot:false,staff:true});
      try {
        const {result}=await f.burst();assert.equal(result.action,'staff_exempt');assert.equal(f.state.puts.length,0);
        const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=?',[gid]);assert.equal(Number(count.total),0);
      } finally {await f.close();}
    });
    await t.test('an unknown SDK outcome remains a durable barrier across a new monitor, new cohort and new DB pool',async()=>{
      const f=await fixture();f.state.putError=new Error('Unknown SDK transport result');
      try {
        assert.equal((await f.burst()).result.action,'ban_review');assert.equal(f.state.puts.length,1);
        const [[first]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);assert.equal(first.status,'review');
        await f.reconnectPool();
        const second=await f.burst(f.monitor());assert.equal(second.result.action,'ban_review');assert.equal(f.state.puts.length,1);
        const [[after]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);assert.equal(after.id,first.id);assert.equal(after.status,'review');
        const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=?',[gid]);assert.equal(Number(count.total),1);
      } finally {await f.close();}
    });
    await t.test('a real policy revocation after plan commit prevents the installed SDK from submitting a ban',async()=>{
      const f=await fixture();f.state.revokeOnPlanned=true;
      try {
        const {result}=await f.burst();assert.equal(result.action,'ban_review');assert.equal(f.state.revoked,true);assert.equal(f.state.puts.length,0);
        const [[row]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);assert.equal(row.status,'review');
      } finally {await f.close();}
    });
    await t.test('a preflight refusal after incident commit does not suppress a new cohort after permissions and cooldown are corrected',async subtest=>{
      const clock={at:Date.now()};subtest.mock.method(Date,'now',()=>clock.at);
      const f=await fixture();f.state.dropPermissionOnIncident=true;
      try {
        const first=await f.burst();assert.equal(first.result.action,'ban_blocked');assert.equal(f.state.permissionDropped,true);
        assert.equal(f.state.puts.length,0);
        const [[prior]]=await db.execute('SELECT * FROM defense_incidents WHERE guild_id=?',[gid]);
        assert.ok(prior);assert.equal(prior.status,'open');
        const priorEvidence=parse(prior.evidence);
        const [[before]]=await db.execute('SELECT COUNT(*) AS total FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(Number(before.total),0,'no durable ban intent exists for the pure preflight refusal');
        f.state.dropPermissionOnIncident=false;f.roles[1].permissions=f.state.originalSentinelPermissions;
        clock.at+=5001;
        // A fresh monitor proves recovery is authorized by a NEW distinct
        // cohort, not by retrying stale process-local evidence or old intent.
        const second=await f.burst(f.monitor());
        assert.equal(second.result.action,'ban');assert.equal(second.result.banOutcome.status,'applied');assert.equal(f.state.puts.length,1);
        const [incidents]=await db.execute('SELECT * FROM defense_incidents WHERE guild_id=?',[gid]);
        assert.equal(incidents.length,2);
        const preserved=incidents.find(row=>row.id===prior.id),current=incidents.find(row=>row.id!==prior.id);
        assert.equal(preserved.status,'open');assert.deepEqual(parse(preserved.evidence),priorEvidence);
        assert.ok(current);assert.equal(parse(current.evidence).score,60);
        assert.ok(parse(current.evidence).messageIds.every(id=>!priorEvidence.messageIds.includes(id)));
        const [[action]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(action.status,'applied');assert.equal(action.incident_id,current.id);
      } finally {await f.close();}
    });
    await t.test('missing Ban Members is recorded durably even before a spam incident or action can be created',async()=>{
      const f=await fixture({banPermission:false});
      try {
        const {result}=await f.burst();assert.equal(result.action,'ban_blocked');assert.equal(f.state.puts.length,0);
        const [[refusal]]=await db.execute("SELECT details FROM security_events WHERE guild_id=? AND event_type='message_rate_ban_needs_review' ORDER BY id DESC LIMIT 1",[gid]);
        assert.match(parse(refusal.details).error,/Ban Members/);assert.equal(parse(refusal.details).incidentId,null);
        const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=?',[gid]);assert.equal(Number(count.total),0);
      } finally {await f.close();}
    });
  } finally {try {await cleanup();}finally{await db.end();await observer.end();}}
});
