import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import mysql from 'mysql2/promise';
import {AuditLogEvent,ChannelType,Client,Events,GatewayIntentBits,Guild,GuildAuditLogsEntry,Message,PermissionFlagsBits as P,Routes} from 'discord.js';
import {runMigrations} from '../src/migrate.js';
import {DEFAULT_POLICY} from '../src/core/defense-policy.js';
import {normalizeAuditEntry} from '../src/discord/defense-adapter.js';
import {handleAuditEntry,processDefenseSignal} from '../src/discord/defense.js';
import {createBotSpamMonitor} from '../src/security/bot-spam.js';
import {createGuildLock} from '../src/defense-lock.js';
import {createDeletionAuditMonitor} from '../src/discord/deletion-audit.js';

const gid='943456789012345678',bot='953456789012345678',owner='963456789012345678';
const actor='973456789012345678',botRole='983456789012345678',actorRole='993456789012345678';
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;

// This suite uses real persistence and installed SDK managers/models. Only
// Discord's REST transport and notifications/fallback containment are replaced.
// No Discord connection, account creation or live attack is performed.
test('MariaDB and SDK bot-attack flow preserves incidents while safely reconsidering unattempted bans',
  {skip:process.env.SENTINEL_MARIADB_TEST!=='1'},async t=>{
  const options={host:'127.0.0.1',port:Number(process.env.MARIADB_TEST_PORT||33317),
    user:process.env.MARIADB_TEST_USER||'root',password:process.env.MARIADB_TEST_PASSWORD||'',
    database:'sentinel_test',supportBigNumbers:true,bigNumberStrings:true};
  const db=await mysql.createConnection(options),observer=await mysql.createConnection(options);
  const auditPool=mysql.createPool({...options,connectionLimit:2});
  async function cleanup() {
    for(const table of ['defense_bot_actions','defense_actions','defense_incidents','defense_events',
      'defense_guilds','security_events','guild_security'])await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[gid]);
  }
  async function fixture({eligible=false,expectClaim=false}={}) {
    await cleanup();
    await db.execute('INSERT INTO defense_guilds (guild_id,policy,hold,updated_ms) VALUES (?,?,0,?)',
      [gid,JSON.stringify({...DEFAULT_POLICY,mode:'enforce',banAttackingBots:true}),Date.now()]);
    const client=new Client({intents:[]});
    client.user=client.users._add({id:bot,username:'Spectrum Security fixture',discriminator:'0',bot:true});
    const role=(id,name,permissions,position)=>({id,name,permissions:String(permissions),position,
      color:0,hoist:false,managed:false,mentionable:false});
    const roles=[role(gid,'@everyone',0n,0),role(botRole,'Spectrum Security',P.BanMembers|P.ViewAuditLog|P.ManageRoles,20),
      role(actorRole,'Attacking bot fixture',P.Administrator,eligible?10:30)];
    const guild=new Guild(client,{id:gid,name:'Local bot-flow fixture',owner_id:owner,roles,features:[],emojis:[],stickers:[]});
    client.guilds.cache.set(gid,guild);
    const state={puts:[],notifications:[],fallbacks:0,serial:0,banned:false,expectClaim,putError:null,
      memberJoinedAt:'2026-01-01T00:00:00.000Z'};
    const memberData=id=>({user:{id,username:id===bot?'Spectrum Security fixture':'Attacking bot fixture',
      discriminator:'0',bot:true},roles:[id===bot?botRole:actorRole],joined_at:state.memberJoinedAt,
      deaf:false,mute:false,flags:0});
    client.rest.get=async path=>{
      if(path===Routes.guild(gid))return {id:gid,name:guild.name,owner_id:owner};
      if(path===Routes.guildRoles(gid))return roles;
      if(path===Routes.guildMember(gid,bot))return memberData(bot);
      if(path===Routes.guildMember(gid,actor)) {
        if(state.banned)throw Object.assign(new Error('Unknown Member'),{code:10007});
        return memberData(actor);
      }
      if(path===Routes.guildBan(gid,actor)&&state.banned)return {reason:null,user:memberData(actor).user};
      throw new Error(`Unexpected fixture SDK GET ${path}`);
    };
    client.rest.put=async(path,request)=>{
      assert.equal(path,Routes.guildBan(gid,actor));
      assert.deepEqual(request.body,{delete_message_seconds:0});
      const expectedId=/^Spectrum Security confirmed bot ban ([0-9a-f-]{36})$/.exec(request.reason)?.[1];
      assert.ok(expectedId,'SDK ban intent must identify its durable action');
      const [[action]]=await observer.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND actor_id=? AND id=?',[gid,actor,expectedId]);
      assert.equal(action?.status,'running');
      assert.equal(request.reason,`Spectrum Security confirmed bot ban ${action.id}`);
      if(state.expectClaim) {
        const [[claim]]=await observer.execute(`SELECT details FROM security_events WHERE guild_id=?
          AND event_type='attacker_ban_recheck_claimed'
          AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.incidentId'))=? ORDER BY id DESC LIMIT 1`,[gid,action.incident_id]);
        assert.ok(claim,'recheck claim must be independently committed before the ban');
        assert.ok(Number.isSafeInteger(parse(claim.details).claimedAtMs));
      }
      state.puts.push({path,request});
      if(state.putError)throw state.putError;
      state.banned=true;
    };
    const services={containActor:async()=>{state.fallbacks++;return 'Fixture fallback inspected.';},
      notifyDefense:async(guild,text)=>state.notifications.push(text)};
    function entry(executor=actor) {
      const serial=++state.serial;
      // A real SDK AuditLogEntry derives its timestamp from its snowflake.
      const id=(((BigInt(Date.now())-1420070400000n)<<22n)|BigInt(serial)).toString();
      return new GuildAuditLogsEntry(guild,{id,user_id:executor,target_id:String(BigInt(actorRole)+BigInt(serial)),
        action_type:AuditLogEvent.ChannelCreate,changes:[{key:'name',new:`fixture-${serial}`}],
        reason:'Local integration fixture; no live Discord request'});
    }
    async function deliver(item=entry()) {
      const event=normalizeAuditEntry(item,guild,bot,Date.now());
      assert.equal(event.kind,'channel_create');assert.equal(event.actorId,item.executorId);
      await processDefenseSignal(guild,event,db,services);return {entry:item,event};
    }
    async function actorIncident() {
      const [[row]]=await db.execute("SELECT * FROM defense_incidents WHERE guild_id=? AND rule_id='nuke.actor-burst' AND actor_id=?",[gid,actor]);
      return row;
    }
    async function claims() {
      const [rows]=await db.execute("SELECT details FROM security_events WHERE guild_id=? AND event_type='attacker_ban_recheck_claimed' ORDER BY id",[gid]);
      return rows.map(row=>parse(row.details));
    }
    async function ageClaims(seconds) {
      assert.ok(Number.isInteger(seconds)&&seconds>=0);
      await db.execute(`UPDATE security_events SET created_at=TIMESTAMPADD(SECOND,?,NOW(3)),
        details=JSON_SET(details,'$.claimedAtMs',CAST(UNIX_TIMESTAMP(NOW(3))*1000-? AS UNSIGNED))
        WHERE guild_id=? AND event_type='attacker_ban_recheck_claimed'`,[-seconds,seconds*1000,gid]);
    }
    function gatewayAuditPath() {
      const callbacks=[];
      const lock=createGuildLock({getPool:()=>auditPool,maxActive:1});
      client.on(Events.GuildAuditLogEntryCreate,(item,receivedGuild)=>{
        assert.equal(receivedGuild,guild);
        const callback=handleAuditEntry(item,receivedGuild,{
          withGuildLock:lock,
          processDefenseSignal:(g,event,connection)=>processDefenseSignal(g,event,connection,services)
        });
        callback.catch(()=>{});callbacks.push(callback);
      });
      function packet(action,executor=actor) {
        const serial=++state.serial;
        return {id:(((BigInt(Date.now())-1420070400000n)<<22n)|BigInt(serial)).toString(),guild_id:gid,
          user_id:executor,target_id:String(BigInt(actorRole)+BigInt(serial)),action_type:action,
          changes:[{key:'name',old_value:`deleted-local-fixture-${serial}`}],
          reason:'Local SDK Gateway integration fixture; no live Discord request'};
      }
      async function deliver(data) {
        const index=callbacks.length;
        const {auditLogEntry:item}=client.actions.GuildAuditLogEntryCreate.handle(data);
        assert.ok(item instanceof GuildAuditLogsEntry);assert.equal(item.executorId,data.user_id);
        assert.equal(item.targetId,data.target_id);assert.equal(callbacks.length,index+1);
        await callbacks[index];
        return {entry:item,event:normalizeAuditEntry(item,guild,bot,Date.now())};
      }
      return {packet,deliver};
    }
    function deletionFallbackPath(action) {
      const gateway=gatewayAuditPath(),packets=[gateway.packet(action),gateway.packet(action)],lookups=[],warnings=[];
      const lock=createGuildLock({getPool:()=>auditPool,maxActive:1});
      const get=client.rest.get;
      client.rest.get=async(path,request)=>{
        if(path!==Routes.guildAuditLog(gid))return get(path,request);
        assert.equal(request.query.get('action_type'),String(action));
        assert.equal(request.query.get('limit'),'25');lookups.push({path,request});
        return {audit_log_entries:packets,users:[],webhooks:[],integrations:[],
          guild_scheduled_events:[],application_commands:[],auto_moderation_rules:[],threads:[]};
      };
      const monitor=createDeletionAuditMonitor({
        handleAuditEntry:async(entry,receivedGuild)=>{
          assert.ok(entry instanceof GuildAuditLogsEntry);assert.equal(receivedGuild,guild);
          await handleAuditEntry(entry,receivedGuild,{withGuildLock:lock,
            processDefenseSignal:(g,event,connection)=>processDefenseSignal(g,event,connection,services)});
        },
        auditEvent:async(...args)=>warnings.push(args),sendSecurityAlert:async(...args)=>warnings.push(args),log:()=>{}
      });
      const objects=packets.map(packet=>action===AuditLogEvent.ChannelDelete?
        client.channels._add({id:packet.target_id,guild_id:gid,type:ChannelType.GuildText,name:'deleted-local-channel',
          position:0,permission_overwrites:[]},guild):
        guild.roles._add(role(packet.target_id,'Deleted local role',0n,1)));
      // Model objects are preserved by the Gateway deletion callback even once
      // their cache entries are gone. Correlation cannot rely on cached targets.
      for(const object of objects) {
        client.channels.cache.delete(object.id);guild.roles.cache.delete(object.id);
      }
      return {gateway,packets,objects,lookups,warnings,monitor};
    }
    async function messagePath() {
      const channelId='1034567890123456789';
      await db.execute(`INSERT INTO guild_security
        (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id,
          spam_enabled,spam_threshold,spam_window_seconds) VALUES (?,1,?,?,?,1,12,8)`,
        [gid,'1134567890123456789','1234567890123456789',channelId]);
      // Construct a local SDK channel model only; this emits no channel event
      // and never sends a Discord create-channel request.
      const channel=client.channels._add({id:channelId,guild_id:gid,type:ChannelType.GuildText,
        name:'local-message-fixture',position:0,permission_overwrites:[]},guild);
      let lockTail=Promise.resolve();const signals=[];
      const monitor=createBotSpamMonitor({
        enqueueSpamCleanup:async()=>({status:'skipped',reason:'Cleanup is covered by its dedicated SDK/MariaDB suite'}),
        guildConfig:async id=>{
          const [[row]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[id]);return row;
        },
        withGuildLock:(id,callback,settings)=>{
          assert.equal(id,gid);assert.equal(settings.priority,40);
          const operation=lockTail.then(()=>callback(db));lockTail=operation.catch(()=>{});return operation;
        },
        processDefenseSignal:async(g,event,connection)=>{
          assert.equal(g,guild);assert.equal(connection,db);signals.push(structuredClone(event));
          await processDefenseSignal(g,event,connection,services);
        },log:()=>{}
      });
      function message() {
        const id=(((BigInt(Date.now())-1420070400000n)<<22n)|BigInt(++state.serial)).toString();
        const {user,...member}=memberData(actor);
        const {message}=client.actions.MessageCreate.handle({id,channel_id:channelId,guild_id:gid,type:0,
          author:user,member,content:'',timestamp:new Date().toISOString(),attachments:[],embeds:[],
          mentions:[],mention_roles:[],mention_everyone:false,pinned:false,tts:false,flags:0,components:[]});
        assert.ok(message instanceof Message);assert.equal(message.channel,channel);assert.equal(message.guild,guild);
        assert.equal(message.member?.id,actor);assert.equal(message.author.bot,true);
        Object.defineProperty(message,'content',{get(){throw new Error('Bot protection must not read Message Content');}});
        return message;
      }
      async function burst(count=12) {
        const messages=Array.from({length:count},()=>message());
        const results=await Promise.all(messages.map(value=>monitor.onBotMessageSecurity(value)));
        return {messages,results};
      }
      return {monitor,message,burst,signals};
    }
    return {client,guild,roles,state,entry,deliver,actorIncident,claims,ageClaims,messagePath,gatewayAuditPath,deletionFallbackPath};
  }
  try {
    await runMigrations(db);
    await t.test('SDK audit deletion ingestion safely initializes missing defense configuration in observe mode without losing evidence',async()=>{
      const f=await fixture({eligible:true});
      try {
        await db.execute('DELETE FROM defense_guilds WHERE guild_id=?',[gid]);
        const path=f.gatewayAuditPath(),packets=[path.packet(AuditLogEvent.RoleDelete),path.packet(AuditLogEvent.RoleDelete)];
        for(const packet of packets)await path.deliver(packet);
        const [[config]]=await db.execute('SELECT policy,hold FROM defense_guilds WHERE guild_id=?',[gid]);
        assert.ok(config);assert.equal(parse(config.policy).mode,'observe');assert.equal(Number(config.hold),0);
        const [events]=await db.execute('SELECT event_id,actor_id,kind FROM defense_events WHERE guild_id=?',[gid]);
        assert.equal(events.length,2);assert.ok(events.every(event=>event.kind==='role_delete'&&event.actor_id===actor));
        assert.deepEqual(new Set(events.map(event=>event.event_id)),new Set(packets.map(packet=>`audit:${packet.id}`)));
        const incident=await f.actorIncident();assert.ok(incident);assert.equal(incident.mode,'observe');
        assert.equal(incident.status,'open');assert.equal(parse(incident.evidence).score,10);
        assert.equal(f.state.puts.length,0);assert.equal(f.state.fallbacks,0);
        const [[actions]]=await db.execute('SELECT COUNT(*) AS total FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(Number(actions.total),0,'default initialization cannot silently authorize a destructive response');
      } finally {f.client.destroy();}
    });
    await t.test('a bot that first outranks Spectrum Security is banned on fresh evidence after role correction without replacing its incident',async()=>{
      const f=await fixture({expectClaim:true});
      try {
        for(let index=0;index<4;index++)await f.deliver();
        const first=await f.actorIncident();assert.equal(first.status,'open');assert.equal(parse(first.evidence).score,12);
        const evidence=parse(first.evidence);assert.equal(f.state.puts.length,0);assert.equal(f.state.fallbacks,1);
        const [[refusal]]=await db.execute("SELECT details FROM security_events WHERE guild_id=? AND event_type='attacking_bot_ban_needs_review' ORDER BY id DESC LIMIT 1",[gid]);
        assert.match(parse(refusal.details).error,/hierarchy/);
        f.roles[1].position=40;
        const fifth=await f.deliver();
        assert.equal(f.state.puts.length,1);assert.equal(f.state.fallbacks,1,'a ban recheck must not repeat role/quarantine fallback');
        assert.equal(f.state.notifications.length,2,'initial detection and confirmed recovery should each notify once');
        const current=await f.actorIncident();assert.equal(current.id,first.id);assert.deepEqual(parse(current.evidence),evidence);
        const [[action]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[gid,first.id]);
        assert.equal(action.status,'applied');assert.equal(action.actor_id,actor);
        const claims=await f.claims();assert.equal(claims.length,1);assert.equal(claims[0].triggerEventId,fifth.event.id);
        assert.equal(claims[0].incidentId,first.id);
        const [[completed]]=await db.execute(`SELECT details FROM security_events WHERE guild_id=?
          AND event_type='attacker_ban_recheck_result' ORDER BY id DESC LIMIT 1`,[gid]);
        assert.equal(parse(completed.details).incidentId,first.id);assert.equal(parse(completed.details).status,'applied');
        assert.equal(parse(completed.details).actionId,action.id);
        await f.deliver();await f.deliver(fifth.entry);
        assert.equal(f.state.puts.length,1);assert.equal((await f.claims()).length,1);
      } finally {f.client.destroy();}
    });
    await t.test('unbannable bots have durable bounded cooldowns and rolling budgets instead of repeated unbounded SDK work',async()=>{
      const f=await fixture();
      try {
        for(let index=0;index<4;index++)await f.deliver();
        await f.deliver();assert.equal((await f.claims()).length,1);
        await f.deliver();assert.equal((await f.claims()).length,1,'fresh events within cooldown cannot claim more work');
        await f.ageClaims(10);await f.deliver();assert.equal((await f.claims()).length,2);
        await f.ageClaims(10);await f.deliver();assert.equal((await f.claims()).length,3);
        await f.ageClaims(10);await f.deliver();assert.equal((await f.claims()).length,3,'rolling per-incident budget is enforced');
        await f.ageClaims(65);await f.deliver();assert.equal((await f.claims()).length,4,'rolling limits recover rather than becoming a lifetime lockout');
        assert.equal(f.state.puts.length,0);assert.equal(f.state.fallbacks,1);
        const [[completed]]=await db.execute(`SELECT COUNT(*) AS total FROM security_events WHERE guild_id=?
          AND event_type='attacker_ban_recheck_result' AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.status'))='blocked'`,[gid]);
        assert.equal(Number(completed.total),4);
      } finally {f.client.destroy();}
    });
    await t.test('a guild-wide recheck budget is durable and recovers on a later fresh event',async()=>{
      const f=await fixture();
      try {
        for(let index=0;index<4;index++)await f.deliver();
        for(let index=0;index<12;index++)await db.execute(`INSERT INTO security_events
          (guild_id,actor_id,event_type,details,created_at) VALUES (?,?,'attacker_ban_recheck_claimed',
          JSON_OBJECT('incidentId',?,'triggerEventId',?,'claimedAtMs',CAST(UNIX_TIMESTAMP(NOW(3))*1000 AS UNSIGNED)),NOW(3))`,
          [gid,String(BigInt(actor)+BigInt(index+1)),randomUUID(),`other-trigger-${index}`]);
        f.roles[1].position=40;
        await f.deliver();assert.equal((await f.claims()).length,12);assert.equal(f.state.puts.length,0);
        await f.ageClaims(65);f.state.expectClaim=true;
        await f.deliver();assert.equal((await f.claims()).length,13);assert.equal(f.state.puts.length,1);
        assert.equal(f.state.fallbacks,1);
      } finally {f.client.destroy();}
    });
    await t.test('unfinished or unknown persisted ban statuses remain barriers to automatic repetition on later bot actions',async()=>{
      const f=await fixture();
      try {
        for(let index=0;index<4;index++)await f.deliver();
        const incident=await f.actorIncident(),actionId=randomUUID();f.roles[1].position=40;
        await db.execute(`INSERT INTO defense_bot_actions (id,incident_id,guild_id,actor_id,status,created_ms,updated_ms)
          VALUES (?,?,?,?,'planned',?,?)`,[actionId,incident.id,gid,actor,Date.now(),Date.now()]);
        for(const status of ['planned','running','review','future_status']) {
          await db.execute('UPDATE defense_bot_actions SET status=? WHERE guild_id=? AND id=?',[status,gid,actionId]);
          await f.deliver();
          assert.equal(f.state.puts.length,0,status);assert.equal((await f.claims()).length,0,status);
        }
        assert.equal(f.state.fallbacks,1);
      } finally {f.client.destroy();}
    });
    await t.test('an actual ambiguous SDK ban request leaves review and is never repeated by fresh attack evidence',async()=>{
      const f=await fixture({eligible:true});f.state.putError=new Error('Unknown REST transport outcome');
      try {
        for(let index=0;index<4;index++)await f.deliver();
        assert.equal(f.state.puts.length,1);
        const incident=await f.actorIncident();
        const [[action]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[gid,incident.id]);
        assert.equal(action.status,'review');
        await f.deliver();await f.deliver();
        assert.equal(f.state.puts.length,1);assert.equal((await f.claims()).length,0);assert.equal(f.state.fallbacks,1);
      } finally {f.client.destroy();}
    });
    await t.test('coordinated bot creates count toward guild defense but a bot ban still requires its own attributed threshold',async()=>{
      const f=await fixture({eligible:true});
      try {
        for(let index=0;index<8;index++)await f.deliver(f.entry(String(BigInt(actor)+BigInt(index+1))));
        await f.deliver();
        assert.equal(await f.actorIncident(),undefined);assert.equal(f.state.puts.length,0);
        const [[guildIncident]]=await db.execute("SELECT * FROM defense_incidents WHERE guild_id=? AND rule_id='nuke.guild-burst'",[gid]);
        assert.equal(guildIncident.actor_id,null);assert.equal(parse(guildIncident.evidence).score,27);
        const [[hold]]=await db.execute('SELECT hold FROM defense_guilds WHERE guild_id=?',[gid]);assert.equal(Number(hold.hold),1);
        for(let index=0;index<3;index++)await f.deliver();
        assert.equal(f.state.puts.length,1);assert.ok(await f.actorIncident());assert.equal(f.state.fallbacks,0);
      } finally {f.client.destroy();}
    });
    for(const [action,kind] of [[AuditLogEvent.ChannelDelete,'channel_delete'],[AuditLogEvent.RoleDelete,'role_delete']]) {
      await t.test(`deleted SDK ${kind} models fall back to exact audit correlation and one confirmed ban without audit Gateway delivery`,async()=>{
        const f=await fixture({eligible:true});let monitor;
        try {
          const path=f.deletionFallbackPath(action);monitor=path.monitor;
          assert.ok(path.objects.every(object=>object.guild===f.guild));
          const results=await Promise.all(path.objects.map(object=>action===AuditLogEvent.ChannelDelete?
            monitor.onChannelDelete(object):monitor.onRoleDelete(object)));
          assert.ok(results.every(result=>result.action==='correlated'));
          assert.deepEqual(new Set(results.map(result=>result.auditId)),new Set(path.packets.map(packet=>packet.id)));
          assert.equal(path.lookups.length,1,'a deletion wave shares a single real SDK audit request');
          assert.deepEqual(path.warnings,[]);assert.equal(f.state.puts.length,1);assert.equal(f.state.fallbacks,0);
          const incident=await f.actorIncident();assert.equal(parse(incident.evidence).score,10);
          const [events]=await db.execute('SELECT event_id,actor_id,kind FROM defense_events WHERE guild_id=?',[gid]);
          assert.equal(events.length,2);assert.ok(events.every(event=>event.kind===kind&&event.actor_id===actor));
          const [[ban]]=await db.execute('SELECT status,actor_id,incident_id FROM defense_bot_actions WHERE guild_id=?',[gid]);
          assert.equal(ban.status,'applied');assert.equal(ban.actor_id,actor);assert.equal(ban.incident_id,incident.id);
          // Late native audit delivery enters the same durable audit-ID dedupe.
          for(const packet of path.packets)await path.gateway.deliver(packet);
          assert.equal(f.state.puts.length,1);
          const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_events WHERE guild_id=?',[gid]);
          assert.equal(Number(count.total),2);
        } finally {monitor?.stop();f.client.destroy();}
      });
      await t.test(`two rapid SDK Gateway ${kind} entries ban their confirmed bot executor through the audit handler`,async()=>{
        const f=await fixture({eligible:true});
        try {
          const path=f.gatewayAuditPath(),packets=[path.packet(action),path.packet(action)];
          assert.equal(f.client.users.cache.has(actor),false,'executor attribution must survive an uncached User');
          assert.ok(packets.every(packet=>!f.guild.channels.cache.has(packet.target_id)&&!f.guild.roles.cache.has(packet.target_id)),
            'deleted targets must not need cached channel or role models');
          const received=await Promise.all(packets.map(packet=>path.deliver(packet)));
          assert.ok(received.every(({event})=>event.kind===kind&&event.actorId===actor));
          const incident=await f.actorIncident();assert.equal(incident.status,'open');
          assert.equal(parse(incident.evidence).score,10);assert.equal(f.state.puts.length,1);
          assert.equal(f.state.fallbacks,0);assert.equal(f.state.notifications.length,1);
          const [events]=await db.execute('SELECT event_id,actor_id,kind FROM defense_events WHERE guild_id=?',[gid]);
          assert.equal(events.length,2);assert.ok(events.every(event=>event.actor_id===actor&&event.kind===kind));
          const [[ban]]=await db.execute('SELECT status,actor_id,incident_id FROM defense_bot_actions WHERE guild_id=?',[gid]);
          assert.equal(ban.status,'applied');assert.equal(ban.actor_id,actor);assert.equal(ban.incident_id,incident.id);
          await path.deliver(packets[1]);
          assert.equal(f.state.puts.length,1);assert.equal((await f.claims()).length,0);
        } finally {f.client.destroy();}
      });
      await t.test(`fresh SDK Gateway ${kind} evidence resumes a hierarchy-blocked incident without repeating fallback`,async()=>{
        const f=await fixture({expectClaim:true});
        try {
          const path=f.gatewayAuditPath();
          await path.deliver(path.packet(action));
          assert.equal(await f.actorIncident(),undefined);assert.equal(f.state.puts.length,0);
          await path.deliver(path.packet(action));
          const first=await f.actorIncident(),evidence=parse(first.evidence);
          assert.equal(evidence.score,10);assert.equal(f.state.puts.length,0);assert.equal(f.state.fallbacks,1);
          const [[refusal]]=await db.execute(`SELECT details FROM security_events WHERE guild_id=?
            AND event_type='attacking_bot_ban_needs_review' ORDER BY id DESC LIMIT 1`,[gid]);
          assert.match(parse(refusal.details).error,/hierarchy/);
          f.roles[1].position=40;
          const freshPacket=path.packet(action),fresh=await path.deliver(freshPacket);
          const current=await f.actorIncident();assert.equal(current.id,first.id);assert.deepEqual(parse(current.evidence),evidence);
          assert.equal(f.state.puts.length,1);assert.equal(f.state.fallbacks,1);assert.equal(f.state.notifications.length,2);
          const claims=await f.claims();assert.equal(claims.length,1);assert.equal(claims[0].score,15);
          assert.equal(claims[0].incidentId,first.id);assert.equal(claims[0].triggerEventId,fresh.event.id);
          const [[ban]]=await db.execute('SELECT status,incident_id FROM defense_bot_actions WHERE guild_id=?',[gid]);
          assert.equal(ban.status,'applied');assert.equal(ban.incident_id,first.id);
          const [[result]]=await db.execute(`SELECT details FROM security_events WHERE guild_id=?
            AND event_type='attacker_ban_recheck_result' ORDER BY id DESC LIMIT 1`,[gid]);
          assert.equal(parse(result.details).status,'applied');assert.equal(parse(result.details).incidentId,first.id);
          await path.deliver(freshPacket);
          assert.equal(f.state.puts.length,1);assert.equal((await f.claims()).length,1);
        } finally {f.client.destroy();}
      });
    }
    await t.test('an unbanned and readded bot needs a new post-ban deletion threshold before a separate confirmed ban',async subtest=>{
      const clock={at:Date.now()};subtest.mock.method(Date,'now',()=>clock.at);
      const f=await fixture({eligible:true});
      try {
        const path=f.gatewayAuditPath(),firstPackets=[path.packet(AuditLogEvent.ChannelDelete),path.packet(AuditLogEvent.RoleDelete)];
        for(const packet of firstPackets)await path.deliver(packet);
        const first=await f.actorIncident(),originalEvidence=parse(first.evidence);
        const [[firstAction]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(firstAction.status,'applied');assert.equal(f.state.puts.length,1);
        // Prepare an old audit delivery at the exact prior-ban boundary. It
        // must never count as evidence of a subsequent attack after rejoining.
        const delayedOld=path.packet(AuditLogEvent.RoleDelete);
        clock.at+=1000;f.state.banned=false;f.state.memberJoinedAt=new Date(clock.at).toISOString();
        f.guild.members.cache.delete(actor);
        await path.deliver(firstPackets[1]);await path.deliver(delayedOld);
        assert.equal(f.state.puts.length,1,'replay and pre-ban evidence cannot repeat an applied ban');
        const freshFirst=await path.deliver(path.packet(AuditLogEvent.ChannelDelete));
        assert.equal(f.state.puts.length,1,'one new deletion cannot borrow the original attack score');
        let [incidents]=await db.execute("SELECT * FROM defense_incidents WHERE guild_id=? AND rule_id='nuke.actor-burst'",[gid]);
        assert.equal(incidents.length,1);
        const freshSecond=await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        assert.equal(f.state.puts.length,2);assert.equal(f.state.fallbacks,0);
        [incidents]=await db.execute("SELECT * FROM defense_incidents WHERE guild_id=? AND rule_id='nuke.actor-burst'",[gid]);
        assert.equal(incidents.length,2);
        const previous=incidents.find(row=>row.id===first.id),repeat=incidents.find(row=>row.id!==first.id);
        assert.equal(previous.status,'open');assert.deepEqual(parse(previous.evidence),originalEvidence);
        assert.ok(repeat);assert.equal(repeat.status,'open');assert.equal(repeat.actor_id,actor);
        const repeatEvidence=parse(repeat.evidence);assert.equal(repeatEvidence.score,10);
        assert.deepEqual(new Set(repeatEvidence.eventIds),new Set([freshFirst.event.id,freshSecond.event.id]));
        const [actions]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? ORDER BY created_ms',[gid]);
        assert.equal(actions.length,2);assert.ok(actions.every(action=>action.status==='applied'));
        assert.equal(actions.find(action=>action.id===firstAction.id).incident_id,first.id);
        const repeatedAction=actions.find(action=>action.id!==firstAction.id);
        assert.equal(repeatedAction.incident_id,repeat.id);assert.ok(Number(repeatedAction.created_ms)>Number(firstAction.updated_ms));
        await path.deliver(path.packet(AuditLogEvent.ChannelDelete));
        assert.equal(f.state.puts.length,2,'the new incident also deduplicates evidence through its own ban boundary');
        // A third membership verifies that subsequent incidents use the most
        // recent applied ban, rather than continually selecting the first one.
        clock.at+=1000;f.state.banned=false;f.state.memberJoinedAt=new Date(clock.at).toISOString();
        f.guild.members.cache.delete(actor);
        const thirdFirst=await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        assert.equal(f.state.puts.length,2,'each reentry needs a complete fresh threshold');
        const thirdSecond=await path.deliver(path.packet(AuditLogEvent.ChannelDelete));
        assert.equal(f.state.puts.length,3);
        [incidents]=await db.execute(`SELECT * FROM defense_incidents WHERE guild_id=?
          AND rule_id='nuke.actor-burst' ORDER BY created_ms DESC`,[gid]);
        assert.equal(incidents.length,3);
        assert.deepEqual(new Set(parse(incidents[0].evidence).eventIds),new Set([thirdFirst.event.id,thirdSecond.event.id]));
        assert.equal(parse(incidents[0].evidence).score,10);
        assert.deepEqual(parse(incidents.find(row=>row.id===first.id).evidence),originalEvidence);
      } finally {f.client.destroy();}
    });
    await t.test('a resolved latest successor cannot make an older open incident suppress the next independently qualifying attack',async subtest=>{
      const clock={at:Date.now()};subtest.mock.method(Date,'now',()=>clock.at);
      const f=await fixture({eligible:true});
      try {
        const path=f.gatewayAuditPath();
        await path.deliver(path.packet(AuditLogEvent.ChannelDelete));await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        const first=await f.actorIncident(),originalEvidence=parse(first.evidence);
        assert.equal(f.state.puts.length,1);
        clock.at+=1000;f.state.banned=false;f.state.memberJoinedAt=new Date(clock.at).toISOString();
        f.guild.members.cache.delete(actor);
        await path.deliver(path.packet(AuditLogEvent.ChannelDelete));await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        assert.equal(f.state.puts.length,2);
        const [[second]]=await db.execute(`SELECT * FROM defense_incidents WHERE guild_id=?
          AND rule_id='nuke.actor-burst' AND id<>? ORDER BY created_ms DESC LIMIT 1`,[gid,first.id]);
        const secondEvidence=parse(second.evidence);
        await db.execute("UPDATE defense_incidents SET status='resolved',resolved_ms=? WHERE guild_id=? AND id=?",
          [clock.at,gid,second.id]);
        // Leave the original incident OPEN: selecting only open incidents would
        // incorrectly revisit A and find its already-resolved successor B.
        clock.at+=1000;f.state.banned=false;f.state.memberJoinedAt=new Date(clock.at).toISOString();
        f.guild.members.cache.delete(actor);
        const thirdFirst=await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        assert.equal(f.state.puts.length,2,'new evidence still must meet its full own threshold');
        const thirdSecond=await path.deliver(path.packet(AuditLogEvent.ChannelDelete));
        assert.equal(f.state.puts.length,3);
        const [incidents]=await db.execute(`SELECT * FROM defense_incidents WHERE guild_id=?
          AND rule_id='nuke.actor-burst' ORDER BY created_ms DESC`,[gid]);
        assert.equal(incidents.length,3);
        const prior=incidents.find(row=>row.id===first.id),resolved=incidents.find(row=>row.id===second.id),current=incidents[0];
        assert.equal(prior.status,'open');assert.deepEqual(parse(prior.evidence),originalEvidence);
        assert.equal(resolved.status,'resolved');assert.deepEqual(parse(resolved.evidence),secondEvidence);
        assert.ok(current.id!==first.id&&current.id!==second.id);assert.equal(current.status,'open');
        assert.equal(parse(current.evidence).score,10);
        assert.deepEqual(new Set(parse(current.evidence).eventIds),new Set([thirdFirst.event.id,thirdSecond.event.id]));
        const [[actions]]=await db.execute("SELECT COUNT(*) AS total FROM defense_bot_actions WHERE guild_id=? AND status='applied'",[gid]);
        assert.equal(Number(actions.total),3);
      } finally {f.client.destroy();}
    });
    await t.test('resolving a confirmed incident cannot let late pre-ban evidence punish a returning bot',async subtest=>{
      const clock={at:Date.now()};subtest.mock.method(Date,'now',()=>clock.at);
      const f=await fixture({eligible:true});
      try {
        const path=f.gatewayAuditPath();
        await path.deliver(path.packet(AuditLogEvent.ChannelDelete));await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        const first=await f.actorIncident(),originalEvidence=parse(first.evidence);
        const [[firstAction]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(firstAction.status,'applied');assert.equal(f.state.puts.length,1);
        const delayedOld=path.packet(AuditLogEvent.RoleDelete);
        await db.execute("UPDATE defense_incidents SET status='resolved',resolved_ms=? WHERE guild_id=? AND id=?",
          [clock.at,gid,first.id]);
        clock.at+=1000;f.state.banned=false;f.state.memberJoinedAt=new Date(clock.at).toISOString();
        f.guild.members.cache.delete(actor);
        const freshFirst=await path.deliver(path.packet(AuditLogEvent.ChannelDelete));
        assert.equal(f.state.puts.length,1,'resolved old evidence cannot lend score to one fresh deletion');
        await path.deliver(delayedOld);
        assert.equal(f.state.puts.length,1,'the rule must not prepend a late pre-ban trigger into post-ban evidence');
        const [[before]]=await db.execute("SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=? AND rule_id='nuke.actor-burst'",[gid]);
        assert.equal(Number(before.total),1);
        const freshSecond=await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        assert.equal(f.state.puts.length,2);
        const [incidents]=await db.execute("SELECT * FROM defense_incidents WHERE guild_id=? AND rule_id='nuke.actor-burst'",[gid]);
        assert.equal(incidents.length,2);
        const prior=incidents.find(row=>row.id===first.id),current=incidents.find(row=>row.id!==first.id);
        assert.equal(prior.status,'resolved');assert.deepEqual(parse(prior.evidence),originalEvidence);
        assert.equal(current.status,'open');assert.equal(parse(current.evidence).score,10);
        assert.deepEqual(new Set(parse(current.evidence).eventIds),new Set([freshFirst.event.id,freshSecond.event.id]));
        const [[after]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND id=?',[gid,firstAction.id]);
        assert.deepEqual(after,firstAction);
      } finally {f.client.destroy();}
    });
    await t.test('a repeat-attack incident can recheck a pure hierarchy refusal using only its own post-ban evidence',async subtest=>{
      const clock={at:Date.now()};subtest.mock.method(Date,'now',()=>clock.at);
      const f=await fixture({eligible:true});
      try {
        const path=f.gatewayAuditPath();
        await path.deliver(path.packet(AuditLogEvent.ChannelDelete));await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        const first=await f.actorIncident(),originalEvidence=parse(first.evidence);
        const [[firstAction]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(firstAction.status,'applied');assert.equal(f.state.puts.length,1);
        clock.at+=1000;f.state.banned=false;f.state.memberJoinedAt=new Date(clock.at).toISOString();
        f.guild.members.cache.delete(actor);f.roles[2].position=30;
        const freshFirst=await path.deliver(path.packet(AuditLogEvent.ChannelDelete));
        const freshSecond=await path.deliver(path.packet(AuditLogEvent.RoleDelete));
        const [[repeat]]=await db.execute(`SELECT * FROM defense_incidents WHERE guild_id=?
          AND rule_id='nuke.actor-burst' AND id<>?`,[gid,first.id]);
        assert.ok(repeat);assert.equal(parse(repeat.evidence).score,10);
        assert.equal(f.state.puts.length,1);assert.equal(f.state.fallbacks,1);
        const [[unattempted]]=await db.execute('SELECT COUNT(*) AS total FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[gid,repeat.id]);
        assert.equal(Number(unattempted.total),0,'the repeated attack has a preflight refusal without an attempted ban');
        const repeatEvidence=parse(repeat.evidence);
        f.roles[1].position=40;f.state.expectClaim=true;
        const third=await path.deliver(path.packet(AuditLogEvent.ChannelDelete));
        assert.equal(f.state.puts.length,2);assert.equal(f.state.fallbacks,1,'recheck must not repeat fallback containment');
        const claims=await f.claims();assert.equal(claims.length,1);assert.equal(claims[0].incidentId,repeat.id);
        assert.equal(claims[0].triggerEventId,third.event.id);assert.equal(claims[0].score,15);
        assert.deepEqual(new Set(claims[0].eventIds),new Set([freshFirst.event.id,freshSecond.event.id,third.event.id]));
        const [incidents]=await db.execute("SELECT * FROM defense_incidents WHERE guild_id=? AND rule_id='nuke.actor-burst'",[gid]);
        assert.equal(incidents.length,2);
        assert.deepEqual(parse(incidents.find(row=>row.id===first.id).evidence),originalEvidence);
        assert.deepEqual(parse(incidents.find(row=>row.id===repeat.id).evidence),repeatEvidence);
        const [[prior]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND id=?',[gid,firstAction.id]);
        assert.deepEqual(prior,firstAction,'the first applied ban journal remains unchanged');
        const [[applied]]=await db.execute('SELECT status,actor_id FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[gid,repeat.id]);
        assert.equal(applied.status,'applied');assert.equal(applied.actor_id,actor);
      } finally {f.client.destroy();}
    });
    await t.test('24 concurrent SDK bot messages alone produce disjoint metadata evidence and one confirmed ban without Message Content',async()=>{
      const f=await fixture({eligible:true});
      try {
        const path=await f.messagePath();
        assert.equal(f.client.options.intents.has(GatewayIntentBits.MessageContent),false);
        const burst=await path.burst(24);
        assert.equal(path.signals.length,2);assert.equal(f.state.puts.length,1);assert.equal(f.state.fallbacks,0);
        assert.equal(f.state.notifications.length,1);assert.equal((await f.claims()).length,0);
        const ids=path.signals.flatMap(event=>{
          assert.equal(event.kind,'bot_message_spam');assert.equal(event.actorId,actor);
          assert.equal(event.details.source,'message-rate');assert.equal(event.details.accountType,'bot');
          assert.equal(event.details.count,12);assert.equal(event.details.windowSeconds,8);
          assert.equal(event.details.messageIds.length,12);assert.equal(Object.hasOwn(event.details,'content'),false);
          return event.details.messageIds;
        });
        assert.equal(new Set(ids).size,24);
        assert.deepEqual(new Set(ids),new Set(burst.messages.map(message=>message.id)));
        const incident=await f.actorIncident();assert.equal(parse(incident.evidence).score,12);
        const [events]=await db.execute('SELECT kind,payload FROM defense_events WHERE guild_id=?',[gid]);
        assert.equal(events.length,2);assert.ok(events.every(row=>row.kind==='bot_message_spam'));
        assert.ok(events.every(row=>!JSON.stringify(parse(row.payload)).includes('"content"')));
        const [[action]]=await db.execute('SELECT status,incident_id,actor_id FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(action.status,'applied');assert.equal(action.incident_id,incident.id);assert.equal(action.actor_id,actor);
        await path.monitor.onBotMessageSecurity(burst.messages[0]);
        assert.equal(path.signals.length,2);assert.equal(f.state.puts.length,1);
      } finally {f.client.destroy();}
    });
    await t.test('fresh SDK message bursts alone can resume a hierarchy-blocked incident after old audit evidence expires',async()=>{
      const f=await fixture({expectClaim:true});
      try {
        for(let index=0;index<4;index++)await f.deliver();
        const first=await f.actorIncident(),originalEvidence=parse(first.evidence);
        assert.equal(f.state.puts.length,0);assert.equal(f.state.fallbacks,1);
        // Age the index and payload together, so none of the original channel
        // signals can authorize the subsequent message-only response.
        const expired=Date.now()-120_000;
        await db.execute(`UPDATE defense_events SET occurred_ms=?,payload=JSON_SET(payload,'$.occurredAt',?)
          WHERE guild_id=?`,[expired,expired,gid]);
        f.roles[1].position=40;
        const path=await f.messagePath();
        await path.burst();
        assert.equal(path.signals.length,1);assert.equal(f.state.puts.length,0);assert.equal((await f.claims()).length,0);
        await path.burst();
        assert.equal(path.signals.length,2);assert.equal(f.state.puts.length,1);assert.equal(f.state.fallbacks,1);
        assert.equal(f.state.notifications.length,2);
        const current=await f.actorIncident();assert.equal(current.id,first.id);
        assert.deepEqual(parse(current.evidence),originalEvidence,'the original incident remains immutable');
        const claims=await f.claims();assert.equal(claims.length,1);assert.equal(claims[0].score,12);
        assert.equal(claims[0].incidentId,first.id);assert.equal(claims[0].triggerEventId,path.signals[1].id);
        assert.equal(claims[0].eventIds.length,2);assert.ok(claims[0].eventIds.every(id=>id.startsWith('bot-spam:')));
        const [[action]]=await db.execute('SELECT status,incident_id FROM defense_bot_actions WHERE guild_id=?',[gid]);
        assert.equal(action.status,'applied');assert.equal(action.incident_id,first.id);
        const [[completed]]=await db.execute(`SELECT details FROM security_events WHERE guild_id=?
          AND event_type='attacker_ban_recheck_result' ORDER BY id DESC LIMIT 1`,[gid]);
        assert.equal(parse(completed.details).status,'applied');assert.equal(parse(completed.details).incidentId,first.id);
      } finally {f.client.destroy();}
    });
  } finally {
    try {await cleanup();}finally {await auditPool.end();await db.end();await observer.end();}
  }
});
