import test from 'node:test';
import assert from 'node:assert/strict';
import mysql from 'mysql2/promise';
import {ChannelType,Client,Guild,Message,Options,PermissionFlagsBits as P,Routes} from 'discord.js';
import {runMigrations} from '../src/migrate.js';
import {DEFAULT_POLICY} from '../src/core/defense-policy.js';
import {createGuildLock} from '../src/defense-lock.js';
import {createBotSpamMonitor} from '../src/security/bot-spam.js';
import {createSpamCleanup} from '../src/security/spam-cleanup.js';

const gid='1954567890123456789',bot='1964567890123456789',owner='1974567890123456789';
const actor='1984567890123456789',other='1994567890123456789',botRole='2004567890123456789',actorRole='2014567890123456789';
const channels=['2024567890123456789','2034567890123456789'];
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;

// Full local SDK/MariaDB path. Discord's transport is replaced before any call;
// this suite cannot connect to Discord or mutate a real guild.
test('MariaDB and SDK scored-spam cleanup deletes only journaled actor messages without weakening bans',
  {skip:process.env.SENTINEL_MARIADB_TEST!=='1'},async t=>{
  const options={host:'127.0.0.1',port:Number(process.env.MARIADB_TEST_PORT||33317),
    user:process.env.MARIADB_TEST_USER||'root',password:process.env.MARIADB_TEST_PASSWORD||'',
    database:'sentinel_test',supportBigNumbers:true,bigNumberStrings:true};
  const db=await mysql.createConnection(options),observer=await mysql.createConnection(options);
  const pool=mysql.createPool({...options,connectionLimit:3});
  async function reset() {
    for(const table of ['spam_cleanup_jobs','defense_bot_actions','defense_actions','defense_incidents','defense_events','defense_guilds','security_events','guild_security'])
      await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[gid]);
  }
  async function fixture({canManage=true,cleanupEnabled=true,deleteError=false,wrongAuthor=false}={}) {
    await reset();
    await db.execute('INSERT INTO defense_guilds (guild_id,policy,hold,updated_ms) VALUES (?,?,0,?)',
      [gid,JSON.stringify({...DEFAULT_POLICY,mode:'observe',banAttackingBots:false,banUserAttackers:false}),Date.now()]);
    await db.execute(`INSERT INTO guild_security
      (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id,spam_enabled,spam_threshold,spam_window_seconds,
        spam_action,spam_score_threshold,spam_score_window_seconds,spam_delete_messages)
      VALUES (?,1,?,?,?,1,5,8,'ban',100,60,?)`,
      [gid,'2044567890123456789','2054567890123456789',channels[0],cleanupEnabled?1:0]);
    const client=new Client({intents:[],makeCache:Options.cacheWithLimits({...Options.DefaultMakeCacheSettings,MessageManager:0})});
    client.user=client.users._add({id:bot,username:'Spectrum Security cleanup fixture',discriminator:'0',bot:true});
    const role=(id,name,permissions,position)=>({id,name,permissions:String(permissions),position,color:0,hoist:false,managed:false,mentionable:false});
    const roles=[role(gid,'@everyone',0n,0),
      role(botRole,'Spectrum Security',P.ViewChannel|P.ReadMessageHistory|P.BanMembers|P.ViewAuditLog|P.ManageRoles|(canManage?P.ManageMessages:0n),20),
      role(actorRole,'Local spam bot',P.Administrator,10)];
    const guild=new Guild(client,{id:gid,name:'Local cleanup fixture',owner_id:owner,roles,features:[],emojis:[],stickers:[]});
    client.guilds.cache.set(gid,guild);
    const channelData=id=>({id,guild_id:gid,type:ChannelType.GuildText,name:'local-cleanup-'+id,position:0,permission_overwrites:[]});
    const models=new Map(channels.map(id=>[id,client.channels._add(channelData(id),guild)]));
    // Poison content only AFTER the SDK deserializes a message. The cleanup
    // must work from metadata even though content is unavailable to callers.
    for(const channel of models.values()) {
      const add=channel.messages._add.bind(channel.messages);
      channel.messages._add=(...args)=>{
        const message=add(...args);
        Object.defineProperty(message,'content',{configurable:true,get(){throw new Error('Cleanup must not read Message Content');}});
        return message;
      };
    }
    const joinedAt=new Date(Date.now()-86400_000).toISOString();
    const memberData=id=>({user:{id,username:id===bot?'Spectrum Security':'Local actor',discriminator:'0',bot:true},
      roles:[id===bot?botRole:actorRole],joined_at:joinedAt,deaf:false,mute:false,flags:0});
    const state={banned:false,serial:0,banRequests:[],deleteRequests:[],fetches:[],order:[],notifications:[],
      records:new Map(),scored:new Set(),receivedEvidence:[],deleteError,wrongAuthor,bursts:0};
    const epoch=1420070400000n;
    function rawMessage(channelId,authorId=actor) {
      const at=Date.now(),id=(((BigInt(at)-epoch)<<22n)|BigInt(++state.serial)).toString();
      return {id,channel_id:channelId,guild_id:gid,type:0,author:{id:authorId,username:'Local fixture',discriminator:'0',bot:true},
        timestamp:new Date(at).toISOString(),content:'',attachments:[],embeds:[],mentions:[],mention_roles:[],mention_everyone:false,
        pinned:false,tts:false,flags:0,components:[]};
    }
    const unrelated=rawMessage(channels[0],other);state.records.set(unrelated.id,unrelated);
    const unscored=rawMessage(channels[1],actor);state.records.set(unscored.id,unscored);
    async function confirmRunning(ids) {
      const [rows]=await observer.execute('SELECT * FROM spam_cleanup_jobs WHERE guild_id=?',[gid]);
      const row=rows.find(item=>item.status==='running');assert.ok(row,'running cleanup intent must be independently committed before deletion');
      assert.equal(row.actor_id,actor);assert.equal(Number(row.membership_ms),Date.parse(joinedAt));
      assert.ok(row.fingerprint);assert.ok(Number(row.triggered_ms)>0);
      const evidence=parse(row.payload);assert.equal(evidence.actorId,actor);
      assert.ok(ids.every(id=>state.scored.has(id)),'only messages belonging to the scored evidence may be deleted');
      assert.ok(!ids.includes(unrelated.id)&&!ids.includes(unscored.id),'unrelated history must never be purged');
      assert.ok(ids.every(id=>evidence.messages.some(item=>item.messageId===id)));
      assert.equal(state.banned,true,'the confirmed ban must precede slower message cleanup');
    }
    client.rest.get=async(path,request)=>{
      if(path===Routes.guild(gid))return {id:gid,name:guild.name,owner_id:owner};
      if(path===Routes.guildRoles(gid))return roles;
      if(path===Routes.guildMember(gid,bot))return memberData(bot);
      if(path===Routes.guildMember(gid,actor)) {
        if(state.banned)throw Object.assign(new Error('Unknown Member'),{code:10007});
        return memberData(actor);
      }
      if(path===Routes.guildBan(gid,actor)&&state.banned)return {reason:null,user:memberData(actor).user};
      for(const channelId of channels) {
        if(path===Routes.channel(channelId))return channelData(channelId);
        const prefix=Routes.channelMessages(channelId)+'/';
        if(path.startsWith(prefix)) {
          const id=path.slice(prefix.length),raw=state.records.get(id);state.fetches.push({path,id});
          if(!raw||raw.channel_id!==channelId)throw Object.assign(new Error('Unknown Message'),{code:10008});
          const response=structuredClone(raw);
          if(state.wrongAuthor&&id===Array.from(state.scored)[0])response.author.id=other;
          return response;
        }
      }
      throw new Error('Unexpected local cleanup SDK GET '+path);
    };
    client.rest.put=async(path,request)=>{
      assert.equal(path,Routes.guildBan(gid,actor));assert.deepEqual(request.body,{delete_message_seconds:0});
      const actionId=/^Spectrum Security confirmed bot ban ([0-9a-f-]{36})$/.exec(request.reason)?.[1];assert.ok(actionId);
      const [[row]]=await observer.execute('SELECT status FROM defense_bot_actions WHERE guild_id=? AND id=?',[gid,actionId]);
      assert.equal(row.status,'running');state.banRequests.push({path,request});state.order.push('ban');state.banned=true;
    };
    client.rest.post=async(path,request)=>{
      const channelId=channels.find(id=>path===Routes.channelBulkDelete(id));assert.ok(channelId,'only exact SDK bulk delete endpoint is allowed');
      const ids=request.body.messages;assert.ok(ids.length>=2&&ids.length<=100);assert.equal(new Set(ids).size,ids.length);
      await confirmRunning(ids);state.order.push('cleanup');state.deleteRequests.push({path,ids:[...ids]});
      if(state.deleteError)throw new Error('Deletion transport outcome unknown');
      for(const id of ids) {assert.equal(state.records.get(id)?.channel_id,channelId);state.records.delete(id);}
    };
    client.rest.delete=async path=>{
      const record=[...state.records.values()].find(item=>path===Routes.channelMessage(item.channel_id,item.id));assert.ok(record);
      await confirmRunning([record.id]);state.order.push('cleanup');state.deleteRequests.push({path,ids:[record.id]});
      if(state.deleteError)throw new Error('Deletion transport outcome unknown');
      state.records.delete(record.id);
    };
    const lock=createGuildLock({getPool:()=>pool,maxActive:2});
    const cleaner=createSpamCleanup({getPool:()=>pool,withGuildLock:lock,sendSecurityAlert:async()=>({queued:true}),log:()=>{}});
    const monitor=createBotSpamMonitor({
      guildConfig:async id=>{const [[row]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[id]);return row;},
      withGuildLock:lock,
      enqueueSpamCleanup:async(g,evidence)=>{
        assert.equal(g,guild);state.receivedEvidence.push(structuredClone(evidence));
        return cleaner.enqueueSpamCleanup(g,evidence);
      },
      processDefenseSignal:async()=>{throw new Error('Explicit spam bans use their own policy');},
      defenseConfig:async()=>{throw new Error('Explicit spam bans use their own policy');},
      sendSecurityAlert:async(...args)=>{state.notifications.push(args);return {queued:true};},log:()=>{}
    });
    function message(channelId) {
      const raw=rawMessage(channelId);state.records.set(raw.id,structuredClone(raw));state.scored.add(raw.id);
      const {user,...member}=memberData(actor);
      const {message}=client.actions.MessageCreate.handle({...raw,author:user,member});
      assert.ok(message instanceof Message);assert.equal(message.channelId,channelId);return message;
    }
    async function burst() {
      const results=[];
      const burstIndex=state.bursts++;
      // Across two bursts: nine IDs share one channel and one ID belongs to
      // another, exercising both actual SDK bulk and single-delete methods.
      for(let index=0;index<5;index++)results.push(await monitor.onBotMessageSecurity(message(channels[burstIndex===0&&index===4?1:0])));
      return results.at(-1);
    }
    return {client,guild,models,state,cleaner,monitor,burst,unrelated,unscored,
      close:async()=>{cleaner.stop();await cleaner.whenIdle();client.destroy();}};
  }
  try {
    await runMigrations(db);
    await t.test('two scored bursts ban first then delete only the exact actor messages across their original channels',async()=>{
      const f=await fixture();
      try {
        const first=await f.burst();assert.equal(first.action,'score_updated');assert.equal(f.state.receivedEvidence.length,0);
        const result=await f.burst();assert.equal(result.action,'ban');assert.equal(result.banOutcome.status,'applied');
        await f.cleaner.whenIdle();
        assert.equal(f.state.banRequests.length,1);assert.equal(f.state.receivedEvidence.length,1);
        assert.equal(f.state.deleteRequests.length,2);assert.equal(f.state.fetches.length,10);
        assert.equal(f.state.records.has(f.unrelated.id),true);assert.equal(f.state.records.has(f.unscored.id),true);
        assert.ok([...f.state.scored].every(id=>!f.state.records.has(id)));
        assert.equal(f.state.order[0],'ban');
        const [[job]]=await db.execute('SELECT * FROM spam_cleanup_jobs WHERE guild_id=?',[gid]);
        assert.equal(job.status,'applied');assert.equal(parse(job.result).summary.deleted,10);
        assert.equal(new Set(parse(job.payload).messages.map(item=>item.channelId)).size,2);
        const deletes=f.state.deleteRequests.length;
        await f.cleaner.enqueueSpamCleanup(f.guild,f.state.receivedEvidence[0]);await f.cleaner.whenIdle();
        assert.equal(f.state.deleteRequests.length,deletes,'duplicate evidence cannot replay cleanup');
      } finally {await f.close();}
    });
    await t.test('a cleanup permission refusal leaves the confirmed ban intact and unrelated messages untouched',async()=>{
      const f=await fixture({canManage:false});
      try {
        await f.burst();const result=await f.burst();assert.equal(result.action,'ban');assert.equal(result.banOutcome.status,'applied');
        await f.cleaner.whenIdle();assert.equal(f.state.banRequests.length,1);assert.equal(f.state.deleteRequests.length,0);
        assert.ok([...f.state.scored].every(id=>f.state.records.has(id)));
        const [[ban]]=await db.execute('SELECT status FROM defense_bot_actions WHERE guild_id=?',[gid]);assert.equal(ban.status,'applied');
        const [[job]]=await db.execute('SELECT * FROM spam_cleanup_jobs WHERE guild_id=?',[gid]);
        assert.match(job.status,/partial|review|skipped/);assert.equal(parse(job.result).summary.deleted,0);
      } finally {await f.close();}
    });
    await t.test('disabled cleanup never plans or deletes messages while the configured scored ban still applies',async()=>{
      const f=await fixture({cleanupEnabled:false});
      try {
        await f.burst();assert.equal((await f.burst()).action,'ban');await f.cleaner.whenIdle();
        assert.equal(f.state.banRequests.length,1);assert.equal(f.state.receivedEvidence.length,0);assert.equal(f.state.deleteRequests.length,0);
        const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM spam_cleanup_jobs WHERE guild_id=?',[gid]);assert.equal(Number(count.total),0);
      } finally {await f.close();}
    });
    await t.test('a fetched author mismatch prevents deleting that message without changing the applied ban',async()=>{
      const f=await fixture({wrongAuthor:true});
      try {
        await f.burst();assert.equal((await f.burst()).action,'ban');await f.cleaner.whenIdle();
        const protectedId=[...f.state.scored][0];assert.equal(f.state.records.has(protectedId),true);
        assert.equal(f.state.deleteRequests.flatMap(item=>item.ids).includes(protectedId),false);
        assert.equal(f.state.records.has(f.unrelated.id),true);assert.equal(f.state.records.has(f.unscored.id),true);
        const [[ban]]=await db.execute('SELECT status FROM defense_bot_actions WHERE guild_id=?',[gid]);assert.equal(ban.status,'applied');
      } finally {await f.close();}
    });
    await t.test('uncertain deletion outcomes are journaled and not repeated after a new cleanup worker is constructed',async()=>{
      const f=await fixture({deleteError:true});let restarted;
      try {
        await f.burst();assert.equal((await f.burst()).action,'ban');await f.cleaner.whenIdle();
        assert.equal(f.state.banRequests.length,1);assert.ok(f.state.deleteRequests.length>=1);
        const attempts=f.state.deleteRequests.length;
        const [[first]]=await db.execute('SELECT * FROM spam_cleanup_jobs WHERE guild_id=?',[gid]);assert.match(first.status,/review|partial/);
        restarted=createSpamCleanup({getPool:()=>pool,withGuildLock:createGuildLock({getPool:()=>pool}),sendSecurityAlert:async()=>({queued:true}),log:()=>{}});
        await restarted.enqueueSpamCleanup(f.guild,f.state.receivedEvidence[0]);
        await restarted.reconcileSpamCleanup(f.client);await restarted.whenIdle();
        assert.equal(f.state.deleteRequests.length,attempts,'running/review intent must survive process-local worker replacement');
        const [[ban]]=await db.execute('SELECT status FROM defense_bot_actions WHERE guild_id=?',[gid]);assert.equal(ban.status,'applied');
      } finally {restarted?.stop();if(restarted)await restarted.whenIdle();await f.close();}
    });
  } finally {try {await reset();}finally{await pool.end();await db.end();await observer.end();}}
});
