import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import mysql from 'mysql2/promise';
import {runMigrations} from '../src/migrate.js';
import {validateSnapshot} from '../src/recovery/schema.js';
import {loadRecoveryKeys} from '../src/recovery/crypto.js';
import {buildRestorePlan,fingerprint} from '../src/recovery/plan.js';
import {
  saveSnapshot,getSnapshot,listSnapshots,exportSnapshot,importSnapshot,deleteSnapshot,
  createRestorePlan,getRestorePlan,startPlan,setPlanStatus,setActionStatus,commitApplied,cancelPlan,
  setReferenceReport,recoveryTimeline
} from '../src/recovery/store.js';
import {defenseConfig,verificationHold,releaseHold} from '../src/defense-store.js';
import {pendingGrants} from '../src/verification-store.js';
import {closePool} from '../src/db.js';

const guildId='733456789012345678',ownerId='833456789012345678',roleId='933456789012345678';
const channelId='133456789012345679',newRoleId='233456789012345679';
const foreignGuild='743456789012345678',quotaGuild='753456789012345678';
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;
const privateMarker='Private configuration used only by a disposable recovery test';

function snapshot(guild=guildId) {
  return validateSnapshot({version:1,guildId:guild,capturedBy:ownerId,createdAt:Date.now(),
    guild:{name:privateMarker},roles:[
      {id:guild,name:'@everyone',permissions:'0',managed:false,everyone:true},
      {id:roleId,name:'Recovery fixture role',permissions:'0',managed:false,everyone:false}
    ],channels:[{id:channelId,type:0,name:'recovery-fixture-channel',parentId:null,permissionOverwrites:[
      {id:guild,type:0,allow:'0',deny:'1024'},{id:roleId,type:0,allow:'1024',deny:'0'}
    ]}],warnings:[],excluded:['Message history']});
}
function currentSnapshot(guild=guildId) {
  const value=snapshot(guild);return validateSnapshot({...value,roles:[value.roles[0]],channels:[]});
}
function keyring(activeKeyId='v1',withOld=true) {
  const keys={v2:Buffer.alloc(32,47).toString('base64')};
  if(withOld)keys.v1=Buffer.alloc(32,31).toString('base64');
  return loadRecoveryKeys({RECOVERY_KEYS_JSON:JSON.stringify({activeKeyId,keys})});
}

// Explicit opt-in, local disposable sentinel_test only. No production config or
// Discord credentials are loaded, and only these fixed test guilds are cleared.
test('MariaDB Phase 4 encrypted persistence, mapping recovery, hold isolation and timelines',
  {skip:process.env.SENTINEL_MARIADB_TEST!=='1'},async t=>{
  const options={host:'127.0.0.1',port:Number(process.env.MARIADB_TEST_PORT||33317),
    user:process.env.MARIADB_TEST_USER||'root',password:process.env.MARIADB_TEST_PASSWORD||'',
    database:'sentinel_test',supportBigNumbers:true,bigNumberStrings:true};
  let db=await mysql.createConnection(options);
  const oldKeys=keyring(),rotatedKeys=keyring('v2');
  const ownedGuilds=[guildId,foreignGuild,quotaGuild];
  const runtimeUser=`recovery_it_${process.pid}`;
  let runtimeUserCreated=false;
  const runtimeEnvironment={NODE_ENV:'development',PUBLIC_BASE_URL:'http://localhost:3000',WEB_PORT:'3000',WEB_HOST:'127.0.0.1',
    DISCORD_TOKEN:'recovery-integration-only-token',DISCORD_APPLICATION_ID:guildId,
    DISCORD_OAUTH_CLIENT_SECRET:'recovery-integration-only-oauth-secret',
    TURNSTILE_SITE_KEY:'1x00000000000000000000AA',TURNSTILE_SECRET_KEY:'1x0000000000000000000000000000000AA',
    MYSQL_HOST:options.host,MYSQL_PORT:String(options.port),MYSQL_USER:runtimeUser,MYSQL_PASSWORD:'recovery-test-only-password',
    MYSQL_DATABASE:'sentinel_test',MYSQL_SSL:'false',TOKEN_LEAK_GUARD:'false',RECOVERY_ENABLED:'false',
    RECOVERY_KEYS_JSON:'',RECOVERY_KEY_FILE:''};
  const previousEnvironment=Object.fromEntries(Object.keys(runtimeEnvironment).map(key=>[key,process.env[key]]));
  async function cleanup() {
    for(const table of ['recovery_restore_mappings','recovery_restore_actions','recovery_restore_plans','recovery_snapshots',
      'security_events','defense_incidents','defense_events','defense_guilds','raid_states','quarantined_members','captcha_sessions','guild_security'])
      for(const guild of ownedGuilds)await db.execute(`DELETE FROM ${table} WHERE guild_id=?`,[guild]);
  }
  let saved,safety,imported,record,roleAction,approvedRoleAfter;
  try {
    await runMigrations(db);await cleanup();
    await t.test('snapshot configuration is authenticated and encrypted at rest, with scoped metadata',async()=>{
      saved=await saveSnapshot(db,snapshot(),ownerId,'Disposable integration snapshot',oldKeys);
      const [[stored]]=await db.execute('SELECT payload,key_id,summary FROM recovery_snapshots WHERE guild_id=? AND id=?',[guildId,saved.id]);
      assert.ok(Buffer.isBuffer(stored.payload));assert.ok(!stored.payload.includes(Buffer.from(privateMarker)));
      assert.ok(!stored.payload.includes(Buffer.from('Recovery fixture role')));
      assert.equal(stored.key_id,'v1');assert.equal(parse(stored.summary).roles,2);
      assert.equal((await getSnapshot(db,guildId,saved.id,oldKeys)).snapshot.guild.name,privateMarker);
      assert.equal((await listSnapshots(db,guildId)).length,1);
      assert.deepEqual(await listSnapshots(db,foreignGuild),[]);
      await assert.rejects(getSnapshot(db,foreignGuild,saved.id,oldKeys),/not found in this server/);
      await assert.rejects(saveSnapshot(db,snapshot(),'843456789012345678','wrong authority',oldKeys),/authority mismatch/);
    });
    await t.test('export and import preserve guild binding while rotating to the current key',async()=>{
      const bytes=await exportSnapshot(db,guildId,saved.id,oldKeys),bundle=JSON.parse(bytes.toString('utf8'));
      assert.equal(bundle.format,'sentinel-encrypted-snapshot');assert.equal(bundle.guildId,guildId);
      assert.ok(!bytes.includes(Buffer.from(privateMarker)));
      imported=await importSnapshot(db,guildId,ownerId,bytes,rotatedKeys);
      assert.notEqual(imported.id,saved.id);assert.equal(imported.keyId,'v2');
      assert.equal((await getSnapshot(db,guildId,saved.id,rotatedKeys)).snapshot.guildId,guildId);
      assert.equal((await getSnapshot(db,guildId,imported.id,keyring('v2',false))).snapshot.capturedBy,ownerId);
      await assert.rejects(getSnapshot(db,guildId,saved.id,keyring('v2',false)),/authenticated/);
      const count=(await listSnapshots(db,guildId)).length;
      await assert.rejects(importSnapshot(db,foreignGuild,ownerId,bytes,rotatedKeys),/binding/);
      const modified=JSON.parse(bytes.toString('utf8'));
      const encrypted=Buffer.from(modified.envelope.ciphertext,'base64');encrypted[0]^=1;modified.envelope.ciphertext=encrypted.toString('base64');
      await assert.rejects(importSnapshot(db,guildId,ownerId,Buffer.from(JSON.stringify(modified)),rotatedKeys),/authenticated/);
      assert.equal((await listSnapshots(db,guildId)).length,count);
    });
    await t.test('unreferenced deletion is guild-scoped and does not delete another server snapshot',async()=>{
      assert.equal(await deleteSnapshot(db,foreignGuild,imported.id,ownerId),false);
      assert.equal(await deleteSnapshot(db,guildId,imported.id,ownerId),true);
      await assert.rejects(getSnapshot(db,guildId,imported.id,rotatedKeys),/not found/);
      assert.equal((await getSnapshot(db,guildId,saved.id,rotatedKeys)).id,saved.id);
    });
    await t.test('plans, actions, existing mappings and safety references are committed together',async()=>{
      safety=await saveSnapshot(db,currentSnapshot(),ownerId,'Safety baseline',rotatedKeys);
      const plan=buildRestorePlan(snapshot(),currentSnapshot(),{mode:'missing',scope:'all'});
      record=await createRestorePlan(db,guildId,saved.id,ownerId,plan,rotatedKeys,{safetySnapshotId:safety.id});
      const [[stored]]=await db.execute('SELECT payload,status FROM recovery_restore_plans WHERE guild_id=? AND id=?',[guildId,record.id]);
      assert.equal(stored.status,'draft');assert.ok(!stored.payload.includes(Buffer.from(privateMarker)));
      assert.ok(!stored.payload.includes(Buffer.from('Recovery fixture role')));
      const recovered=await getRestorePlan(db,guildId,record.id,rotatedKeys);
      assert.equal(recovered.actions.length,plan.actions.length);assert.equal(recovered.mappings.length,plan.mappings.length);
      assert.equal(recovered.mappings.find(map=>map.kind==='role'&&map.oldId===guildId).newId,guildId);
      assert.equal(recovered.mappings.find(map=>map.kind==='role'&&map.oldId===roleId).status,'unresolved');
      assert.equal(recovered.safetySnapshotId,safety.id);
      roleAction=recovered.actions.find(action=>action.kind==='role_create');assert.ok(roleAction);
      approvedRoleAfter=plan.actions.find(action=>action.id===roleAction.id).after;
      await assert.rejects(deleteSnapshot(db,guildId,saved.id,ownerId),/referenced/);
      await assert.rejects(deleteSnapshot(db,guildId,safety.id,ownerId),/referenced/);
      await assert.rejects(getRestorePlan(db,foreignGuild,record.id,rotatedKeys),/not found in this server/);
    });
    await t.test('a malformed action rolls back the whole new plan instead of persisting a partial journal',async()=>{
      const [[before]]=await db.execute('SELECT COUNT(*) AS total FROM recovery_restore_plans WHERE guild_id=?',[guildId]);
      const plan=buildRestorePlan(snapshot(),currentSnapshot());
      plan.actions[1].id='not-an-action-id';
      await assert.rejects(createRestorePlan(db,guildId,saved.id,ownerId,plan,rotatedKeys),/Invalid planned action/);
      const [[after]]=await db.execute('SELECT COUNT(*) AS total FROM recovery_restore_plans WHERE guild_id=?',[guildId]);
      assert.equal(Number(after.total),Number(before.total));
      const [[orphan]]=await db.execute(`SELECT COUNT(*) AS total FROM recovery_restore_actions a
        LEFT JOIN recovery_restore_plans p ON p.id=a.plan_id WHERE a.guild_id=? AND p.id IS NULL`,[guildId]);
      assert.equal(Number(orphan.total),0);
    });
    await t.test('starting execution commits the independent recovery hold and persistent defense hold',async()=>{
      await startPlan(db,guildId,record.id,ownerId);
      assert.equal((await getRestorePlan(db,guildId,record.id,rotatedKeys)).status,'running');
      assert.equal((await defenseConfig(guildId,db)).hold,true);assert.equal(await verificationHold(guildId,db),true);
      await assert.rejects(releaseHold(guildId,db),/Complete or explicitly cancel recovery/);
    });
    await t.test('running calls survive reconnect and mapping failures roll back their applied transition',async()=>{
      await setActionStatus(db,guildId,record.id,roleAction.id,'running');
      await db.end();db=await mysql.createConnection(options);
      let recovered=await getRestorePlan(db,guildId,record.id,rotatedKeys);
      assert.equal(recovered.actions.find(action=>action.id===roleAction.id).status,'running');
      await assert.rejects(commitApplied(db,guildId,record.id,roleAction.id,{targetId:newRoleId,
        mapping:{kind:'channel',oldId:roleId,newId:newRoleId},
        details:{confirmed:true,confirmedFingerprint:fingerprint(approvedRoleAfter)}},rotatedKeys),/mapping/);
      // The approved mapping is correct, but a database fault after the action
      // update must still roll back the complete applied receipt and mapping.
      const mappingFailure={beginTransaction:()=>db.beginTransaction(),commit:()=>db.commit(),rollback:()=>db.rollback(),
        execute:async(sql,params)=>{
          if(sql.startsWith('UPDATE recovery_restore_mappings'))throw new Error('Injected mapping persistence failure');
          return db.execute(sql,params);
        }};
      await assert.rejects(commitApplied(mappingFailure,guildId,record.id,roleAction.id,{targetId:newRoleId,
        mapping:{kind:'role',oldId:roleId,newId:newRoleId},
        details:{confirmed:true,confirmedFingerprint:fingerprint(approvedRoleAfter)}},rotatedKeys),/Injected mapping persistence failure/);
      recovered=await getRestorePlan(db,guildId,record.id,rotatedKeys);
      assert.equal(recovered.actions.find(action=>action.id===roleAction.id).status,'running');
      assert.equal(recovered.actions.find(action=>action.id===roleAction.id).targetId,null);
      assert.equal(recovered.mappings.find(map=>map.kind==='role'&&map.oldId===roleId).newId,null);
    });
    await t.test('confirmed action and old-to-new mapping commit atomically and persist across reconnect',async()=>{
      await commitApplied(db,guildId,record.id,roleAction.id,{targetId:newRoleId,
        mapping:{kind:'role',oldId:roleId,newId:newRoleId},
        details:{confirmed:true,confirmedFingerprint:fingerprint(approvedRoleAfter)}},rotatedKeys);
      const pending=await getRestorePlan(db,guildId,record.id,rotatedKeys);
      for(const action of pending.actions.filter(action=>action.status==='planned'))
        await setActionStatus(db,guildId,record.id,action.id,'blocked',{error:'Fixture manual review'});
      await setPlanStatus(db,guildId,record.id,'completed');
      await setReferenceReport(db,guildId,record.id,[{field:'unverified_role_id',status:'manual_review'}],rotatedKeys);
      await db.end();db=await mysql.createConnection(options);
      const recovered=await getRestorePlan(db,guildId,record.id,rotatedKeys);
      const action=recovered.actions.find(item=>item.id===roleAction.id),mapping=recovered.mappings.find(item=>item.kind==='role'&&item.oldId===roleId);
      assert.equal(action.status,'applied');assert.equal(action.targetId,newRoleId);assert.equal(action.details.confirmed,true);
      assert.equal(action.details.confirmedFingerprint,fingerprint(approvedRoleAfter));
      assert.equal(action.details.authenticatedReceipt.algorithm,'AES-256-GCM');
      assert.equal(mapping.newId,newRoleId);assert.equal(mapping.status,'created');
      assert.deepEqual(recovered.referenceReport,[{field:'unverified_role_id',status:'manual_review'}]);
      await assert.rejects(setActionStatus(db,foreignGuild,record.id,roleAction.id,'skipped'),/unavailable/);
    });
    await t.test('database tampering cannot forge authenticated snapshot metadata, receipts, mappings or reference reports',async()=>{
      const [[snapshotRow]]=await db.execute('SELECT created_ms FROM recovery_snapshots WHERE guild_id=? AND id=?',[guildId,saved.id]);
      await db.execute('UPDATE recovery_snapshots SET created_ms=created_ms+1 WHERE guild_id=? AND id=?',[guildId,saved.id]);
      await assert.rejects(getSnapshot(db,guildId,saved.id,rotatedKeys),/authenticated metadata/);
      await db.execute('UPDATE recovery_snapshots SET created_ms=? WHERE guild_id=? AND id=?',[snapshotRow.created_ms,guildId,saved.id]);
      const [[planRow]]=await db.execute('SELECT expires_ms,reference_report FROM recovery_restore_plans WHERE guild_id=? AND id=?',[guildId,record.id]);
      await db.execute('UPDATE recovery_restore_plans SET expires_ms=expires_ms+1 WHERE guild_id=? AND id=?',[guildId,record.id]);
      await assert.rejects(getRestorePlan(db,guildId,record.id,rotatedKeys),/could not be authenticated/);
      await db.execute('UPDATE recovery_restore_plans SET expires_ms=? WHERE guild_id=? AND id=?',[planRow.expires_ms,guildId,record.id]);
      await db.execute('UPDATE recovery_restore_mappings SET new_id=? WHERE guild_id=? AND plan_id=? AND object_kind=\'role\' AND old_id=?',
        ['243456789012345679',guildId,record.id,roleId]);
      await assert.rejects(getRestorePlan(db,guildId,record.id,rotatedKeys),/could not be authenticated/);
      await db.execute('UPDATE recovery_restore_mappings SET new_id=? WHERE guild_id=? AND plan_id=? AND object_kind=\'role\' AND old_id=?',
        [newRoleId,guildId,record.id,roleId]);
      const [[actionRow]]=await db.execute('SELECT details FROM recovery_restore_actions WHERE guild_id=? AND plan_id=? AND id=?',[guildId,record.id,roleAction.id]);
      await db.execute("UPDATE recovery_restore_actions SET details='{}' WHERE guild_id=? AND plan_id=? AND id=?",[guildId,record.id,roleAction.id]);
      await assert.rejects(getRestorePlan(db,guildId,record.id,rotatedKeys),/could not be authenticated/);
      await db.execute('UPDATE recovery_restore_actions SET details=? WHERE guild_id=? AND plan_id=? AND id=?',
        [JSON.stringify(parse(actionRow.details)),guildId,record.id,roleAction.id]);
      await db.execute("UPDATE recovery_restore_plans SET reference_report='[]' WHERE guild_id=? AND id=?",[guildId,record.id]);
      await assert.rejects(getRestorePlan(db,guildId,record.id,rotatedKeys),/could not be authenticated/);
      await db.execute('UPDATE recovery_restore_plans SET reference_report=? WHERE guild_id=? AND id=?',
        [JSON.stringify(parse(planRow.reference_report)),guildId,record.id]);
      // A later uncertain-error path cannot erase a successfully committed receipt.
      await setActionStatus(db,guildId,record.id,roleAction.id,'review',{error:'Lost commit acknowledgement'});
      assert.equal((await getRestorePlan(db,guildId,record.id,rotatedKeys)).actions.find(action=>action.id===roleAction.id).status,'applied');
    });
    await t.test('completion and cancellation do not silently release the persistent defense hold',async()=>{
      await setPlanStatus(db,guildId,record.id,'completed');
      assert.equal((await defenseConfig(guildId,db)).hold,true);assert.equal(await verificationHold(guildId,db),true);
      await releaseHold(guildId,db);assert.equal(await verificationHold(guildId,db),false);
      const next=await createRestorePlan(db,guildId,saved.id,ownerId,buildRestorePlan(snapshot(),currentSnapshot()),rotatedKeys);
      await startPlan(db,guildId,next.id,ownerId);await setPlanStatus(db,guildId,next.id,'review');
      // Even an independent/manual clearing of the global flag cannot bypass
      // an unresolved recovery journal's own verification barrier.
      await db.execute('UPDATE defense_guilds SET hold=0 WHERE guild_id=?',[guildId]);
      assert.equal(await verificationHold(guildId,db),true);
      await assert.rejects(releaseHold(guildId,db),/Complete or explicitly cancel recovery/);
      await db.execute('UPDATE defense_guilds SET hold=1 WHERE guild_id=?',[guildId]);
      assert.equal(await cancelPlan(db,guildId,next.id,ownerId),true);
      assert.equal((await defenseConfig(guildId,db)).hold,true);assert.equal(await verificationHold(guildId,db),true);
      assert.equal(await cancelPlan(db,guildId,next.id,ownerId),false);
      await releaseHold(guildId,db);assert.equal(await verificationHold(guildId,db),false);
    });
    await t.test('timeline unions recovery and security history with prepared limits, guild isolation and redaction',async()=>{
      const configured='integration-only-credential-not-a-real-token',before=process.env.DISCORD_TOKEN;
      process.env.DISCORD_TOKEN=configured;
      try {
        await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
          [guildId,ownerId,'recovery_timeline_fixture',JSON.stringify({token:'must redact',nested:{message:`failure ${configured}`}})]);
        await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
          [foreignGuild,ownerId,'foreign_timeline_fixture',JSON.stringify({marker:'foreign-data-must-not-appear'})]);
        await db.execute(`INSERT INTO defense_incidents
          (id,guild_id,rule_id,actor_id,scope_key,mode,evidence,created_ms)
          VALUES (?,?,'fixture.rule',?,'integration','observe','{}',?)`,[randomUUID(),guildId,ownerId,Date.now()]);
        const timeline=await recoveryTimeline(db,guildId,{hours:1,limit:100});
        assert.ok(['security','defense','restore','restore_action'].every(source=>timeline.some(row=>row.source===source)));
        const serialized=JSON.stringify(timeline);assert.ok(!serialized.includes(configured));assert.ok(!serialized.includes('must redact'));
        assert.ok(!serialized.includes('foreign-data-must-not-appear'));
        assert.equal((await recoveryTimeline(db,guildId,{hours:1,limit:2})).length,2);
        for(const options of [{hours:0},{hours:721},{limit:0},{limit:201}])
          await assert.rejects(recoveryTimeline(db,guildId,options),/Invalid timeline range/);
      } finally {if(before===undefined)delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=before;}
    });
    await t.test('pending grants respect persistent quarantine and recovery state independently of global flags',async()=>{
      await db.query("CREATE USER ?@'%' IDENTIFIED BY ?",[runtimeUser,runtimeEnvironment.MYSQL_PASSWORD]);runtimeUserCreated=true;
      await db.query("GRANT SELECT,INSERT,UPDATE,DELETE ON sentinel_test.* TO ?@'%'",[runtimeUser]);
      Object.assign(process.env,runtimeEnvironment);
      const memberId='543456789012345679',joinedMs=Date.now()-60_000;
      const verifiedRoleId='343456789012345679',quarantineRoleId='443456789012345679';
      await db.execute(`INSERT INTO guild_security (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id,quarantine_role_id)
        VALUES (?,1,?,?,?,?)`,[guildId,roleId,verifiedRoleId,channelId,quarantineRoleId]);
      await db.execute(`INSERT INTO captcha_sessions
        (guild_id,user_id,session_id,status,issued_ms,expires_ms,updated_ms,membership_ms)
        VALUES (?,?,?,'granting',?,?,?,?)`,[guildId,memberId,randomUUID(),Date.now()-30_000,Date.now()+300_000,Date.now()-30_000,joinedMs]);
      const eligible=async()=>(await pendingGrants()).some(row=>row.guild_id===guildId&&row.user_id===memberId);
      assert.equal(await eligible(),true);
      await db.execute(`INSERT INTO quarantined_members
        (guild_id,user_id,case_id,status,role_id,member_joined_ms,saved_roles,journal,source,created_ms,updated_ms)
        VALUES (?,?,?,'applying',?,?,'[]','[]','owner',?,?)`,[guildId,memberId,randomUUID(),quarantineRoleId,joinedMs,Date.now(),Date.now()]);
      for(const status of ['applying','active','review','releasing','unrecognized_state']) {
        await db.execute('UPDATE quarantined_members SET status=? WHERE guild_id=? AND user_id=?',[status,guildId,memberId]);
        assert.equal(await eligible(),false,status);
      }
      // Disabling future quarantine does not release an already quarantined member.
      await db.execute('UPDATE guild_security SET quarantine_enabled=0 WHERE guild_id=?',[guildId]);
      assert.equal(await eligible(),false);
      await db.execute("UPDATE quarantined_members SET status='released' WHERE guild_id=? AND user_id=?",[guildId,memberId]);
      assert.equal(await eligible(),true);
      const holdPlan=await createRestorePlan(db,guildId,saved.id,ownerId,buildRestorePlan(snapshot(),currentSnapshot()),rotatedKeys);
      await startPlan(db,guildId,holdPlan.id,ownerId);
      await db.execute('UPDATE defense_guilds SET hold=0 WHERE guild_id=?',[guildId]);
      assert.equal(await eligible(),false);
      await setPlanStatus(db,guildId,holdPlan.id,'review');assert.equal(await eligible(),false);
      await cancelPlan(db,guildId,holdPlan.id,ownerId);assert.equal(await eligible(),true);
      await assert.rejects(db.execute('UPDATE guild_security SET quarantine_role_id=verified_role_id WHERE guild_id=?',[guildId]),/CONSTRAINT|check/i);
      await assert.rejects(db.execute('UPDATE guild_security SET quarantine_role_id=unverified_role_id WHERE guild_id=?',[guildId]),/CONSTRAINT|check/i);
      const [[settings]]=await db.execute('SELECT quarantine_role_id FROM guild_security WHERE guild_id=?',[guildId]);
      assert.equal(settings.quarantine_role_id,quarantineRoleId);
    });
    await t.test('snapshot and plan quotas reject new encrypted work before exceeding bounded guild state',async()=>{
      const stamp=Date.now(),snapshotIds=Array.from({length:100},()=>randomUUID());
      const snapshotSql=`INSERT INTO recovery_snapshots (id,guild_id,actor_id,label,created_ms,key_id,payload,summary) VALUES `+
        snapshotIds.map(()=>"(?,?,?,'quota fixture',?,'v1',X'7B7D','{}')").join(',');
      await db.execute(snapshotSql,snapshotIds.flatMap(id=>[id,quotaGuild,ownerId,stamp]));
      await assert.rejects(saveSnapshot(db,snapshot(quotaGuild),ownerId,'beyond quota',oldKeys),/Snapshot quota reached/);
      const planIds=Array.from({length:200},()=>randomUUID());
      const planSql=`INSERT INTO recovery_restore_plans
        (id,guild_id,snapshot_id,actor_id,status,created_ms,expires_ms,updated_ms,payload) VALUES `+
        planIds.map(()=>"(?,?,?,?,'cancelled',?,?,?,X'7B7D')").join(',');
      await db.execute(planSql,planIds.flatMap(id=>[id,quotaGuild,snapshotIds[0],ownerId,stamp,stamp+3600000,stamp]));
      await assert.rejects(createRestorePlan(db,quotaGuild,snapshotIds[0],ownerId,
        buildRestorePlan(snapshot(quotaGuild),currentSnapshot(quotaGuild)),oldKeys),/Restore plan quota reached/);
      const [[snapshots]]=await db.execute('SELECT COUNT(*) AS total FROM recovery_snapshots WHERE guild_id=?',[quotaGuild]);
      const [[plans]]=await db.execute('SELECT COUNT(*) AS total FROM recovery_restore_plans WHERE guild_id=?',[quotaGuild]);
      assert.equal(Number(snapshots.total),100);assert.equal(Number(plans.total),200);
    });
  } finally {
    await closePool();
    if(runtimeUserCreated)await db.query("DROP USER IF EXISTS ?@'%'",[runtimeUser]);
    for(const [name,value] of Object.entries(previousEnvironment)) {
      if(value===undefined)delete process.env[name];else process.env[name]=value;
    }
    await cleanup();await db.end();
  }
});
