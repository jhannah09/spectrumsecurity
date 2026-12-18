import test from 'node:test';
import assert from 'node:assert/strict';
import mysql from 'mysql2/promise';
import { runMigrations, splitSqlStatements } from '../src/migrate.js';
import { ensureDefense, defenseConfig, savePolicy, recordSignal, resolveIncident, releaseHold,
  planRoleActions, actionState, incidentActions, verificationHold, jsonValue } from '../src/defense-store.js';
import {beginWebChallenge,pendingGrants,createOAuthState} from '../src/verification-store.js';
import {withGuildLock} from '../src/defense-lock.js';
import {closePool} from '../src/db.js';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { randomToken, hashToken } from '../src/core/tokens.js';

// Never points at the production config. The opt-in database must be disposable.
test('MariaDB migrations, existing-schema upgrade, durable holds and verification races',
  {skip:process.env.SENTINEL_MARIADB_TEST!=='1'},async t=>{
  const options={host:'127.0.0.1',port:Number(process.env.MARIADB_TEST_PORT||33317),
    user:process.env.MARIADB_TEST_USER||'root',password:process.env.MARIADB_TEST_PASSWORD||'',
    database:'sentinel_test',supportBigNumbers:true,bigNumberStrings:true};
  let db=await mysql.createConnection(options);
  const guildId='123456789012345678';
  const gateGuildId='523456789012345678';
  const userId='623456789012345678';
  const mysqlUser=`sentinel_it_${process.pid}`;
  let createdUser=false;
  const upgradeDatabase=`sentinel_upgrade_it_${process.pid}`;
  let createdUpgradeDatabase=false;
  const testEnvironment={NODE_ENV:'development',PUBLIC_BASE_URL:'http://localhost:3000',WEB_PORT:'3000',
    DISCORD_TOKEN:'local-discord-test-token',DISCORD_APPLICATION_ID:guildId,
    DISCORD_OAUTH_CLIENT_SECRET:'local-oauth-test-secret',
    TURNSTILE_SITE_KEY:'1x00000000000000000000AA',TURNSTILE_SECRET_KEY:'1x0000000000000000000000000000000AA',
    MYSQL_HOST:options.host,MYSQL_PORT:String(options.port),MYSQL_USER:mysqlUser,MYSQL_PASSWORD:'local-test-only',
    MYSQL_DATABASE:'sentinel_test',MYSQL_SSL:'false',TOKEN_LEAK_GUARD:'false'};
  const previousEnvironment=Object.fromEntries(Object.keys(testEnvironment).map(key=>[key,process.env[key]]));
  const event=(id,kind='channel_delete',actorId='223456789012345678')=>({id,guildId,actorId,
    targetId:'323456789012345678',kind,occurredAt:Date.now(),details:{}});
  try {
    await t.test('upgrade of an existing Phase 2 schema retains configuration and membership data',async()=>{
      await db.query(`CREATE DATABASE ${upgradeDatabase} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
      createdUpgradeDatabase=true;
      const upgrade=await mysql.createConnection({...options,database:upgradeDatabase});
      try {
        // Reproduce the uploaded schema without using this release's migration history.
        for(const name of ['001_mariadb.sql','002_phase2_mariadb.sql']) {
          const sql=await readFile(new URL(`../migrations/${name}`,import.meta.url),'utf8');
          for(const statement of sql.split(';')) {
            const trimmed=statement.replace(/^\s*(?:--[^\n]*\n\s*)*/g,'').trim();
            if(trimmed) await upgrade.query(trimmed);
          }
        }
        const fixtureGuild='103456789012345678';
        await upgrade.execute(`INSERT INTO guild_security
          (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id,raid_join_threshold,spam_enabled)
          VALUES (?,1,'u','v','c',77,0)`,[fixtureGuild]);
        await upgrade.execute(`INSERT INTO captcha_sessions
          (guild_id,user_id,session_id,status,issued_ms,expires_ms,updated_ms)
          VALUES (?,'user','legacy','granting',?,?,?)`,[fixtureGuild,Date.now(),Date.now()+300_000,Date.now()]);
        await upgrade.execute(`INSERT INTO raid_states
          (guild_id,status,expires_ms,updated_ms) VALUES (?,'active',?,?)`,[fixtureGuild,Date.now()+60_000,Date.now()]);
        await runMigrations(upgrade);await runMigrations(upgrade);
        const [[preserved]]=await upgrade.execute('SELECT * FROM guild_security WHERE guild_id=?',[fixtureGuild]);
        assert.equal(preserved.enabled,1);assert.equal(preserved.raid_join_threshold,77);assert.equal(preserved.spam_enabled,0);
        assert.equal(preserved.raid_mode,'observe');
        const [[legacy]]=await upgrade.execute('SELECT * FROM captcha_sessions WHERE guild_id=?',[fixtureGuild]);
        assert.equal(legacy.session_id,'legacy');assert.equal(legacy.status,'granting');assert.equal(legacy.membership_ms,null);
        assert.equal(await verificationHold(fixtureGuild,upgrade),true);
      } finally {await upgrade.end();}
    });
    await t.test('uploaded Phase 3 history and category routes survive upgrade without trusting legacy exemptions',async()=>{
      const phase3Database=`sentinel_phase3_it_${process.pid}`;
      await db.query(`CREATE DATABASE ${phase3Database} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
      const phase3=await mysql.createConnection({...options,database:phase3Database});
      try {
        for(const name of ['001_mariadb.sql','002_phase2_mariadb.sql']) {
          const sql=await readFile(new URL(`../migrations/${name}`,import.meta.url),'utf8');
          for(const statement of splitSqlStatements(sql)) await phase3.query(statement);
        }
        const legacyGuild='113456789012345678';
        await phase3.execute(`INSERT INTO guild_security
          (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id,alert_channel_id)
          VALUES (?,1,'u','v','c','213456789012345678')`,[legacyGuild]);
        for(const name of ['003_alert_channels.sql','004_phase3_antinuke.sql']) {
          const sql=await readFile(new URL(`fixtures/phase3/${name}`,import.meta.url),'utf8');
          for(const statement of splitSqlStatements(sql)) await phase3.query(statement);
        }
        await phase3.execute("UPDATE guild_security SET nuke_mode='contain' WHERE guild_id=?",[legacyGuild]);
        await phase3.execute("INSERT INTO antinuke_trusted_users (guild_id,user_id,added_by) VALUES (?,'old-operator','owner')",[legacyGuild]);
        await phase3.execute(`INSERT INTO antinuke_incidents (guild_id,executor_id,status,last_kind,score,event_count,expires_ms,removed_roles_json,updated_ms)
          VALUES (?,'old-actor','contained','role_delete',20,4,?,'["historical-role"]',?)`,[legacyGuild,Date.now()+60000,Date.now()]);
        await runMigrations(phase3);await runMigrations(phase3);await ensureDefense(legacyGuild,phase3);
        assert.equal((await defenseConfig(legacyGuild,phase3)).policy.mode,'observe');
        const [[route]]=await phase3.execute('SELECT channel_id FROM guild_alert_channels WHERE guild_id=?',[legacyGuild]);
        assert.equal(route.channel_id,'213456789012345678');
        const [[trusted]]=await phase3.execute('SELECT COUNT(*) AS total FROM antinuke_trusted_users WHERE guild_id=?',[legacyGuild]);
        assert.equal(Number(trusted.total),1);
        const [[legacy]]=await phase3.execute('SELECT removed_roles_json FROM antinuke_incidents WHERE guild_id=?',[legacyGuild]);
        assert.deepEqual(JSON.parse(legacy.removed_roles_json),['historical-role']);
      } finally {await phase3.end();await db.query(`DROP DATABASE ${phase3Database}`);}
    });
    await t.test('fresh migrations apply and are idempotent',async()=>{
      await runMigrations(db); await runMigrations(db);
      const [[row]]=await db.execute('SELECT COUNT(*) AS total FROM schema_migrations');
      assert.equal(Number(row.total),14);
      const [[column]]=await db.execute(`SELECT COUNT(*) AS total FROM information_schema.COLUMNS
        WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='captcha_sessions' AND COLUMN_NAME='membership_ms'`);
      assert.equal(Number(column.total),1);
    });
    await t.test('manual SQL bundles use the selected database and can be followed by tracked migrations',async()=>{
      const manualDatabase=`sentinel_manual_it_${process.pid}`;
      await db.query(`CREATE DATABASE ${manualDatabase} CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
      const manual=await mysql.createConnection({...options,database:manualDatabase});
      try {
        for(const name of ['discord-sentinel-mariadb.sql','phase2-upgrade.sql','phase3-upgrade.sql','phase4-upgrade.sql']) {
          const sql=await readFile(new URL(`../${name}`,import.meta.url),'utf8');
          const statements=splitSqlStatements(sql);
          assert.ok(!statements.some(statement=>/^USE\s|^CREATE\s+DATABASE\s/i.test(statement)));
          for(const statement of statements) await manual.query(statement);
        }
        await runMigrations(manual);
        const [[count]]=await manual.execute('SELECT COUNT(*) AS total FROM schema_migrations');
        assert.equal(Number(count.total),14);
        const [[table]]=await manual.execute(`SELECT COUNT(*) AS total FROM information_schema.TABLES
          WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='managed_automod_rules'`);
        assert.equal(Number(table.total),1);
      } finally {await manual.end();await db.query(`DROP DATABASE ${manualDatabase}`);}
    });
    // Only test-owned guild rows are cleared.
    for (const table of ['defense_actions','defense_incidents','defense_events','defense_guilds'])
      await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[guildId]);
    await ensureDefense(guildId,db);
    await t.test('MariaDB JSON text is parsed before evaluating persisted policy and evidence',async()=>{
      const [[row]]=await db.query("SELECT JSON_OBJECT('rule', 'value') AS payload");
      assert.deepEqual(jsonValue(row.payload),{rule:'value'});
      const conf=await defenseConfig(guildId,db);
      assert.equal(conf.policy.version,1);assert.equal(conf.policy.mode,'observe');
    });
    let observed,enforced;
    const one=event('audit:one'),two=event('audit:two');
    await t.test('observe creates evidence and incidents without a hold',async()=>{
      assert.deepEqual(await recordSignal(one,db),[]);
      const result=await recordSignal(two,db);
      assert.equal(result.length,1); observed=result[0];
      assert.equal(observed.mode,'observe');
      assert.equal((await defenseConfig(guildId,db)).hold,false);
    });
    await t.test('duplicates remain deduplicated after reconnection',async()=>{
      await db.end(); db=await mysql.createConnection(options);
      assert.deepEqual(await recordSignal(two,db),[]);
      const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_events WHERE guild_id=?',[guildId]);
      assert.equal(Number(count.total),2);
    });
    await t.test('observe incident cannot suppress a later enforced incident',async()=>{
      const conf=await defenseConfig(guildId,db);
      await savePolicy(guildId,{...conf.policy,mode:'enforce'},db);
      const result=await recordSignal(event('audit:three'),db);
      assert.equal(result.length,1); enforced=result[0];
      assert.equal(enforced.mode,'enforce');
      assert.equal((await defenseConfig(guildId,db)).hold,true);
    });
    await t.test('hold cannot release until enforcement incident is resolved',async()=>{
      await assert.rejects(releaseHold(guildId,db),/Resolve open/);
      assert.equal(await resolveIncident(guildId,enforced.id,db),true);
      await releaseHold(guildId,db);
      assert.equal((await defenseConfig(guildId,db)).hold,false);
      assert.equal(await resolveIncident(guildId,observed.id,db),true);
    });
    await t.test('committed removal plans and uncertain action states survive restart',async()=>{
      const snapshots=[{id:'423456789012345678',name:'moderator',permissions:'8',membershipMs:Date.now(),remainingRoleIds:[guildId]}];
      const [action]=await planRoleActions(enforced,snapshots,db);
      assert.equal(action.status,'planned');
      await actionState(action.id,'running',db);
      await db.end(); db=await mysql.createConnection(options);
      const [persisted]=await incidentActions(guildId,enforced.id,db);
      assert.equal(persisted.status,'running');
      assert.deepEqual(persisted.snapshot,snapshots[0]);
    });
    await t.test('invalid and stale signals do not alter durable evidence',async()=>{
      assert.deepEqual(await recordSignal({...event('old'),occurredAt:Date.now()-121_000},db),[]);
      await assert.rejects(recordSignal({...event('bad'),kind:'unsupported'},db),/normalized/);
      const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_events WHERE guild_id=?',[guildId]);
      assert.equal(Number(count.total),3); // invalid insertion rolled back
    });
    await t.test('incident budget saturation creates one durable hold and remains bounded',async()=>{
      const saturatedGuild='133456789012345678';
      for(const table of ['defense_actions','defense_incidents','defense_events','defense_guilds'])
        await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[saturatedGuild]);
      await ensureDefense(saturatedGuild,db);
      const conf=await defenseConfig(saturatedGuild,db);
      await savePolicy(saturatedGuild,{...conf.policy,mode:'enforce'},db);
      for(let i=0;i<20;i++) await db.execute(`INSERT INTO defense_incidents
        (id,guild_id,rule_id,scope_key,mode,evidence,created_ms) VALUES (?,?,'test',?,'enforce','{}',?)`,
        [randomUUID(),saturatedGuild,`test:${i}`,Date.now()]);
      await recordSignal({...event('audit:cap1'),guildId:saturatedGuild},db);
      const result=await recordSignal({...event('audit:cap2'),guildId:saturatedGuild},db);
      assert.equal(result.length,1);assert.equal(result[0].ruleId,'system.incident-budget');
      assert.equal(result[0].actorId,null);
      assert.equal((await defenseConfig(saturatedGuild,db)).hold,true);
      assert.deepEqual(await recordSignal({...event('audit:cap3'),guildId:saturatedGuild},db),[]);
      const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=?',[saturatedGuild]);
      assert.equal(Number(count.total),21);
    });
    // Stores use their normal pool with credentials limited to this disposable DB.
    await db.query("CREATE USER ?@'%' IDENTIFIED BY ?",[mysqlUser,'local-test-only']);
    createdUser=true;
    await db.query("GRANT SELECT,INSERT,UPDATE,DELETE ON sentinel_test.* TO ?@'%'",[mysqlUser]);
    Object.assign(process.env,testEnvironment);
    for(const table of ['captcha_sessions','raid_states','defense_guilds','guild_security']) {
      await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[gateGuildId]);
    }
    await db.execute(`INSERT INTO guild_security (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id)
      VALUES (?,1,?,?,?)`,[gateGuildId,'723456789012345678','823456789012345678','923456789012345678']);
    await ensureDefense(gateGuildId,db);
    const [[gate]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[gateGuildId]);
    const joinedMs=Date.now()-60_000;
    await t.test('legacy unbound granting challenges can be reissued with current membership',async()=>{
      const now=Date.now();
      await db.execute(`INSERT INTO captcha_sessions
        (guild_id,user_id,session_id,status,issued_ms,expires_ms,updated_ms,membership_ms)
        VALUES (?,?,'legacy-unbound','granting',?,?,?,NULL)`,[gateGuildId,userId,now-30_000,now+300_000,now-30_000]);
      assert.equal((await pendingGrants()).some(row=>row.guild_id===gateGuildId),false);
      const result=await beginWebChallenge(gate,gateGuildId,userId,joinedMs);
      assert.equal(result.kind,'created');assert.equal(typeof result.ticket,'string');
      const [[session]]=await db.execute('SELECT * FROM captcha_sessions WHERE guild_id=? AND user_id=?',[gateGuildId,userId]);
      assert.equal(session.status,'pending');assert.notEqual(session.session_id,'legacy-unbound');
      assert.equal(Number(session.membership_ms),joinedMs);
    });
    await t.test('bound granting challenge cannot be replaced within the same membership',async()=>{
      await db.execute("UPDATE captcha_sessions SET status='granting',updated_ms=? WHERE guild_id=? AND user_id=?",[Date.now()-30_000,gateGuildId,userId]);
      const [[before]]=await db.execute('SELECT session_id FROM captcha_sessions WHERE guild_id=? AND user_id=?',[gateGuildId,userId]);
      assert.equal((await beginWebChallenge(gate,gateGuildId,userId,joinedMs)).kind,'granting');
      const [[after]]=await db.execute('SELECT session_id FROM captcha_sessions WHERE guild_id=? AND user_id=?',[gateGuildId,userId]);
      assert.equal(after.session_id,before.session_id);
    });
    await t.test('pending grant worker excludes held guilds and unbound old sessions',async()=>{
      let grants=await pendingGrants();
      assert.equal(grants.some(row=>row.guild_id===gateGuildId&&row.user_id===userId),true);
      await db.execute('UPDATE defense_guilds SET hold=1 WHERE guild_id=?',[gateGuildId]);
      grants=await pendingGrants();
      assert.equal(grants.some(row=>row.guild_id===gateGuildId),false);
      await db.execute('UPDATE defense_guilds SET hold=0 WHERE guild_id=?',[gateGuildId]);
      await db.execute('UPDATE captcha_sessions SET membership_ms=NULL WHERE guild_id=? AND user_id=?',[gateGuildId,userId]);
      assert.equal((await pendingGrants()).some(row=>row.guild_id===gateGuildId),false);
      const result=await beginWebChallenge(gate,gateGuildId,userId,joinedMs+10_000);
      assert.equal(result.kind,'created');
    });
    await t.test('concurrent OAuth attempts obey the per-ticket allowance of five',async()=>{
      await db.execute("UPDATE captcha_sessions SET issued_ms=0 WHERE guild_id=? AND user_id=?",[gateGuildId,userId]);
      const challenge=await beginWebChallenge(gate,gateGuildId,userId,joinedMs+10_000);
      assert.equal(challenge.kind,'created');
      const states=await Promise.all(Array.from({length:12},()=>createOAuthState(challenge.ticket,randomToken())));
      assert.equal(states.filter(Boolean).length,5);
      const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM oauth_states WHERE ticket_hash=?',[hashToken(challenge.ticket)]);
      assert.equal(Number(count.total),5);
    });
    await t.test('planned, active and degraded raid holds block grants but expired and observed states do not',async()=>{
      await db.execute(`UPDATE captcha_sessions SET status='granting',updated_ms=?,membership_ms=?
        WHERE guild_id=? AND user_id=?`,[Date.now()-30_000,joinedMs,gateGuildId,userId]);
      for(const status of ['planned','active','degraded','observed','ended']) {
        await db.execute(`INSERT INTO raid_states (guild_id,status,expires_ms,updated_ms)
          VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE status=VALUES(status),expires_ms=VALUES(expires_ms),updated_ms=VALUES(updated_ms)`,
          [gateGuildId,status,Date.now()+60_000,Date.now()]);
        const held=['planned','active','degraded'].includes(status);
        assert.equal(await verificationHold(gateGuildId,db),held,`${status} hold`);
        assert.equal((await pendingGrants()).some(row=>row.guild_id===gateGuildId),!held,`${status} worker eligibility`);
      }
      await db.execute("UPDATE raid_states SET status='active',expires_ms=? WHERE guild_id=?",[Date.now()-1,gateGuildId]);
      assert.equal(await verificationHold(gateGuildId,db),false);
      assert.equal((await pendingGrants()).some(row=>row.guild_id===gateGuildId),true);
      await db.execute('DELETE FROM raid_states WHERE guild_id=?',[gateGuildId]);
    });
    await t.test('guild lock serializes work, preserves hold visibility, and releases after failure',async()=>{
      const order=[];
      let unlock,entered;
      const canContinue=new Promise(resolve=>{unlock=resolve;});
      const didEnter=new Promise(resolve=>{entered=resolve;});
      const first=withGuildLock(gateGuildId,async locked=>{
        order.push('first-start');
        await locked.execute('UPDATE defense_guilds SET hold=1 WHERE guild_id=?',[gateGuildId]);
        entered();await canContinue;order.push('first-end');
      });
      await didEnter;
      const second=withGuildLock(gateGuildId,async locked=>{
        order.push('second');
        assert.equal((await defenseConfig(gateGuildId,locked)).hold,true);
      });
      // A queued call must not enter before the first callback releases the lock.
      await new Promise(resolve=>setImmediate(resolve));
      assert.deepEqual(order,['first-start']);unlock();
      await Promise.all([first,second]);
      assert.deepEqual(order,['first-start','first-end','second']);
      await assert.rejects(withGuildLock(gateGuildId,async()=>{throw new Error('intentional callback failure');}),/intentional/);
      await withGuildLock(gateGuildId,async locked=>{
        await locked.execute('UPDATE defense_guilds SET hold=0 WHERE guild_id=?',[gateGuildId]);
      });
      assert.equal((await defenseConfig(gateGuildId,db)).hold,false);
    });
  } finally {
    await closePool();
    if(createdUser) await db.query("DROP USER IF EXISTS ?@'%'",[mysqlUser]);
    if(createdUpgradeDatabase) await db.query(`DROP DATABASE ${upgradeDatabase}`);
    for(const [key,value] of Object.entries(previousEnvironment)) {
      if(value===undefined) delete process.env[key];else process.env[key]=value;
    }
    await db.end();
  }
});
