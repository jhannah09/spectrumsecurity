import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import mysql from 'mysql2/promise';
import {AuditLogEvent,PermissionFlagsBits as P} from 'discord.js';
import {runMigrations} from '../src/migrate.js';
import {DEFAULT_POLICY} from '../src/core/defense-policy.js';
import {banAttackingBot,isExpectedSelfBan} from '../src/discord/bot-ban.js';
import {inspectAttackerBan} from '../src/discord/ban-diagnostics.js';

const guildId='863456789012345678',ownerId='873456789012345678',botId='883456789012345678',targetId='893456789012345678';
const foreignId='903456789012345678';
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;

// Explicit opt-in, local disposable sentinel_test database only. All stored
// fixtures use this one synthetic guild. No deployment config/pool is loaded.
test('MariaDB attacking-bot ban journal, real authorization and restart safety',
  {skip:process.env.SENTINEL_MARIADB_TEST!=='1'},async t=>{
  const connectionOptions={host:'127.0.0.1',port:Number(process.env.MARIADB_TEST_PORT||33317),
    user:process.env.MARIADB_TEST_USER||'root',password:process.env.MARIADB_TEST_PASSWORD||'',
    database:'sentinel_test',supportBigNumbers:true,bigNumberStrings:true};
  let db=await mysql.createConnection(connectionOptions);
  const observer=await mysql.createConnection(connectionOptions);
  async function cleanup() {
    for(const table of ['defense_bot_actions','defense_actions','defense_incidents','defense_events','defense_guilds','security_events'])
      await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[guildId]);
  }
  async function reconnect() {await db.end();db=await mysql.createConnection(connectionOptions);}
  function wrapped(overrides={}) {
    return {execute:(...args)=>db.execute(...args),beginTransaction:()=>db.beginTransaction(),
      commit:()=>db.commit(),rollback:()=>db.rollback(),...overrides};
  }
  async function fixture() {
    const now=Date.now(),incidentId=randomUUID(),state={bans:[],confirmations:0,banError:null,verify:null};
    await db.execute(`INSERT INTO defense_guilds (guild_id,policy,hold,updated_ms) VALUES (?,?,1,?)
      ON DUPLICATE KEY UPDATE policy=VALUES(policy),hold=1,updated_ms=VALUES(updated_ms)`,
      [guildId,JSON.stringify({...DEFAULT_POLICY,mode:'enforce',banAttackingBots:true}),now]);
    await db.execute(`INSERT INTO defense_incidents
      (id,guild_id,rule_id,actor_id,scope_key,mode,evidence,status,created_ms)
      VALUES (?,?,'nuke.actor-burst',?,?,'enforce',?,'open',?)`,
      [incidentId,guildId,targetId,`nuke.actor-burst:${targetId}`,JSON.stringify({score:10,eventIds:[]}),now]);
    const incident={id:incidentId,guildId,actorId:targetId,kind:'nuke',ruleId:'nuke.actor-burst',mode:'enforce'};
    const me={id:botId,permissions:{has:permission=>permission===P.BanMembers},roles:{highest:{position:50}}};
    const member={id:targetId,guild:{id:guildId},user:{bot:true},bannable:true,
      roles:{highest:{comparePositionTo:()=>-1}},ban:async options=>{
        // A separate physical connection proves both records were committed,
        // rather than only visible inside the mutation connection's transaction.
        const [[action]]=await observer.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[guildId,incidentId]);
        assert.equal(action.status,'running');assert.equal(action.actor_id,targetId);
        const [[journal]]=await observer.execute(`SELECT details FROM security_events
          WHERE guild_id=? AND event_type='attacking_bot_ban_planned'
            AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.actionId'))=?`,[guildId,action.id]);
        assert.equal(parse(journal.details).incidentId,incidentId);
        assert.equal(parse(journal.details).deleteMessageSeconds,0);
        assert.equal(options.deleteMessageSeconds,0);assert.equal(options.reason,`Spectrum Security confirmed bot ban ${action.id}`);
        state.bans.push(options);if(state.verify)await state.verify(action);
        if(state.banError)throw state.banError;
        return {id:targetId};
      }};
    const guild={id:guildId,ownerId,client:{user:{id:botId}},fetch:async()=>guild,roles:{fetch:async()=>{}},
      members:{fetchMe:async()=>me,fetch:async options=>{assert.deepEqual(options,{user:targetId,force:true});return member;}},
      bans:{fetch:async options=>{state.confirmations++;assert.deepEqual(options,{user:targetId,force:true,cache:false});return {user:{id:targetId}};}}};
    const services={now:()=>now};
    return {now,state,incident,member,me,guild,services,
      run:(connection=db)=>banAttackingBot(guild,incident,connection,services),
      action:async()=>{const [[row]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[guildId,incidentId]);return row;}};
  }
  function audit(f,actionId) {
    const entry={id:'913456789012345678',executorId:botId,targetId,action:AuditLogEvent.MemberBanAdd,
      createdTimestamp:f.now,reason:`Spectrum Security confirmed bot ban ${actionId}`};
    const event={id:`audit:${entry.id}`,guildId,actorId:botId,targetId,kind:'member_ban',occurredAt:f.now,
      details:{selfExecutor:true,auditAction:AuditLogEvent.MemberBanAdd}};
    return {event,entry};
  }
  try {
    await runMigrations(db);await cleanup();
    await t.test('committed plan/running rows precede REST and applied bans survive reconnect without deleting history',async()=>{
      const f=await fixture(),result=await f.run();
      assert.equal(result.status,'applied');assert.equal(f.state.bans.length,1);assert.equal(f.state.confirmations,1);
      const action=await f.action();assert.equal(action.id,result.actionId);assert.equal(action.status,'applied');
      const [[done]]=await db.execute(`SELECT details FROM security_events
        WHERE guild_id=? AND event_type='attacking_bot_banned' AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.actionId'))=?`,[guildId,action.id]);
      assert.equal(parse(done.details).deleteMessageSeconds,0);
      await reconnect();assert.equal((await f.action()).status,'applied');
      assert.equal((await f.run()).status,'applied');assert.equal(f.state.bans.length,1);
    });
    await t.test('the guild/incident uniqueness constraint prevents a second persistent ban action',async()=>{
      const f=await fixture(),result=await f.run();assert.equal(result.status,'applied');
      await assert.rejects(db.execute(`INSERT INTO defense_bot_actions
        (id,incident_id,guild_id,actor_id,status,created_ms,updated_ms) VALUES (?,?,?,?,'planned',?,?)`,
        [randomUUID(),f.incident.id,guildId,targetId,f.now,f.now]),error=>error.code==='ER_DUP_ENTRY');
      const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[guildId,f.incident.id]);
      assert.equal(Number(count.total),1);assert.equal(f.state.bans.length,1);
    });
    await t.test('expected own-ban audits require a real matching action/incident join and narrow journal time',async()=>{
      const f=await fixture();f.state.verify=async action=>{
        const {event,entry}=audit(f,action.id);assert.equal(await isExpectedSelfBan(event,entry,observer),true,'Durable running state corroborates the in-flight ban');
      };
      const result=await f.run(),{event,entry}=audit(f,result.actionId);
      assert.equal(await isExpectedSelfBan(event,entry,db),true);
      await db.execute('UPDATE defense_incidents SET actor_id=? WHERE guild_id=? AND id=?',[ownerId,guildId,f.incident.id]);
      assert.equal(await isExpectedSelfBan(event,entry,db),false);
      await db.execute('UPDATE defense_incidents SET actor_id=?,mode=? WHERE guild_id=? AND id=?',[targetId,'observe',guildId,f.incident.id]);
      assert.equal(await isExpectedSelfBan(event,entry,db),false);
      await db.execute('UPDATE defense_incidents SET mode=? WHERE guild_id=? AND id=?',['enforce',guildId,f.incident.id]);
      await db.execute('UPDATE defense_bot_actions SET updated_ms=? WHERE guild_id=? AND id=?',[f.now-30001,guildId,result.actionId]);
      assert.equal(await isExpectedSelfBan(event,entry,db),false);
      await db.execute('UPDATE defense_bot_actions SET updated_ms=? WHERE guild_id=? AND id=?',[f.now,guildId,result.actionId]);
      assert.equal(await isExpectedSelfBan({...event,guildId:foreignId},entry,db),false);
      assert.equal(await isExpectedSelfBan(event,{...entry,targetId:ownerId},db),false);
      assert.equal(await isExpectedSelfBan(event,entry,db),true);
    });
    await t.test('a plan transaction rolls back if its security journal cannot persist',async()=>{
      const f=await fixture();
      const failing=wrapped({execute:async(sql,args)=>{
        if(sql.startsWith('INSERT INTO security_events')&&args[2]==='attacking_bot_ban_planned')throw new Error('Injected durable-plan journal failure');
        return db.execute(sql,args);
      }});
      const result=await f.run(failing);assert.equal(result.status,'review');assert.equal(f.state.bans.length,0);
      assert.equal(await f.action(),undefined);
      const [[count]]=await db.execute(`SELECT COUNT(*) AS total FROM security_events
        WHERE guild_id=? AND event_type='attacking_bot_ban_planned' AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.incidentId'))=?`,[guildId,f.incident.id]);
      assert.equal(Number(count.total),0);
    });
    await t.test('an ambiguous SDK ban persists review and never repeats after reconnect',async()=>{
      const f=await fixture();f.state.banError=new Error('Ban response lost after possible success');
      const first=await f.run();assert.equal(first.status,'review');assert.equal(f.state.bans.length,1);
      assert.equal((await f.action()).status,'review');assert.equal(f.state.confirmations,0);
      await reconnect();const second=await f.run();assert.equal(second.status,'review');assert.match(second.message,/no automatic retry/);
      assert.equal(f.state.bans.length,1);
      const {event,entry}=audit(f,first.actionId);assert.equal(await isExpectedSelfBan(event,entry,db),false);
    });
    await t.test('a running action left by a process interruption does not resume against Discord',async()=>{
      const f=await fixture(),actionId=randomUUID();
      await db.execute(`INSERT INTO defense_bot_actions
        (id,incident_id,guild_id,actor_id,status,created_ms,updated_ms) VALUES (?,?,?,?,'running',?,?)`,
        [actionId,f.incident.id,guildId,targetId,f.now,f.now]);
      await reconnect();const result=await f.run();assert.equal(result.status,'review');assert.equal(result.actionId,actionId);
      assert.equal(f.state.bans.length,0);assert.equal((await f.action()).status,'running');
    });
    await t.test('a lost acknowledgement preserves an actually applied row and does not issue another ban',async()=>{
      const f=await fixture();let lost=false;
      const uncertain=wrapped({execute:async(sql,args)=>{
        const result=await db.execute(sql,args);
        if(!lost&&sql.startsWith('UPDATE defense_bot_actions SET status=?')&&args[0]==='applied') {
          lost=true;throw new Error('Applied database acknowledgement lost');
        }
        return result;
      }});
      const result=await f.run(uncertain);assert.equal(result.status,'review');assert.equal(lost,true);
      assert.equal((await f.action()).status,'applied');assert.equal(f.state.bans.length,1);
      await reconnect();assert.equal((await f.run()).status,'applied');assert.equal(f.state.bans.length,1);
      const {event,entry}=audit(f,result.actionId);assert.equal(await isExpectedSelfBan(event,entry,db),true);
    });
    await t.test('a refusal before ban planning remains visible in the real database inspector',async()=>{
      const f=await fixture();f.me.permissions.has=()=>false;
      const result=await f.run();assert.equal(result.status,'blocked');assert.equal(await f.action(),undefined);
      const text=await inspectAttackerBan(f.guild,{...f.incident,created_ms:f.now},db);
      assert.match(text,/Last recorded ban refusal:.*Ban Members/);assert.match(text,/Ban Members: NO/);
      assert.match(text,/Spectrum Security role above account: YES/);assert.equal(f.state.bans.length,0);
    });
    await t.test('real policy and incident changes after plan commit block the pending ban',async()=>{
      for(const change of ['observe','ban-disabled','resolved','redirected']) {
        const f=await fixture();let changed=false;
        const drifting=wrapped({commit:async()=>{
          await db.commit();changed=true;
          if(change==='observe'||change==='ban-disabled')await db.execute('UPDATE defense_guilds SET policy=? WHERE guild_id=?',
            [JSON.stringify({...DEFAULT_POLICY,mode:change==='observe'?'observe':'enforce',banAttackingBots:change!=='ban-disabled'}),guildId]);
          if(change==='resolved')await db.execute("UPDATE defense_incidents SET status='resolved' WHERE guild_id=? AND id=?",[guildId,f.incident.id]);
          if(change==='redirected')await db.execute('UPDATE defense_incidents SET actor_id=? WHERE guild_id=? AND id=?',[ownerId,guildId,f.incident.id]);
        }});
        const result=await f.run(drifting);assert.equal(changed,true);assert.equal(result.status,'review');
        assert.equal(f.state.bans.length,0);assert.equal((await f.action()).status,'review');
      }
    });
  } finally {
    try {await cleanup();}finally{await db.end();await observer.end();}
  }
});
