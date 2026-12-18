import test from 'node:test';
import assert from 'node:assert/strict';
import { AuditLogEvent, PermissionFlagsBits as P } from 'discord.js';
import { normalizeAuditEntry, planContainment } from '../src/discord/defense-adapter.js';
import { isExpectedSelfRestore, handleAuditEntry, processDefenseSignal } from '../src/discord/defense.js';
import { evaluateDefense } from '../src/core/defense-policy.js';

const now=1_800_000_000_000;
const guildId='123456789012345678',botId='223456789012345678',recipientId='323456789012345678';
const roleId='423456789012345678',otherRoleId='523456789012345678';
const incidentId='b33e38df-abc0-4dd8-b1e6-67bf571ba683';
const reason=`Spectrum Security owner-approved restore ${incidentId}`;
function fixture() {
  const guild={id:guildId,ownerId:'owner',client:{user:{id:botId}},roles:{cache:new Map([
    [roleId,{id:roleId,permissions:{bitfield:P.Administrator}}],
    [otherRoleId,{id:otherRoleId,permissions:{bitfield:P.ViewChannel}}]
  ])}};
  const entry={id:'audit-entry',executorId:botId,targetId:recipientId,createdTimestamp:now,
    action:AuditLogEvent.MemberRoleUpdate,reason,changes:[{key:'$add',new:[{id:roleId}]}]};
  const event=normalizeAuditEntry(entry,guild,botId,now);
  const row={guild_id:guildId,actor_id:recipientId,role_id:roleId,incident_id:incidentId,status:'restored',updated_ms:String(now)};
  const queries=[];
  const rows=[row];
  const db={execute:async(sql,params)=>{queries.push({sql,params});return [rows];}};
  return {guild,entry,event,row,rows,queries,db};
}

test('own destructive actions count as attributed evidence but cannot authorize self containment',async()=>{
  const {guild}=fixture();
  const events=['first','second'].map((id,index)=>normalizeAuditEntry({id,executorId:botId,targetId:`channel-${index}`,
    action:AuditLogEvent.ChannelDelete,createdTimestamp:now-index},guild,botId,now));
  assert.equal(events[0].details.selfExecutor,true);
  const [finding]=evaluateDefense(events,events[0],undefined,now);
  assert.equal(finding.actorId,botId);assert.equal(finding.ruleId,'nuke.actor-burst');
  assert.equal((await planContainment(guild,botId)).blocked,'self_action');
});

test('only exact recent owner-restore journal rows exempt own privileged role additions',async()=>{
  for(const status of ['restoring','restored']) {
    const f=fixture();f.row.status=status;
    assert.equal(await isExpectedSelfRestore(f.event,f.entry,f.db),true);
    assert.equal(f.queries.length,1);
    assert.deepEqual(f.queries[0].params,[guildId,recipientId,incidentId,now-30_000,now+30_000]);
    assert.match(f.queries[0].sql,/status IN \('restoring','restored'\)/);
  }
});

test('journal timestamp matching includes only the exact thirty-second window',async()=>{
  for(const offset of [-30_000,30_000]) {
    const f=fixture();f.row.updated_ms=String(now+offset);
    assert.equal(await isExpectedSelfRestore(f.event,f.entry,f.db),true);
  }
  for(const offset of [-30_001,30_001]) {
    const f=fixture();f.row.updated_ms=String(now+offset);
    assert.equal(await isExpectedSelfRestore(f.event,f.entry,f.db),false);
  }
});

test('forged reasons and absent or mismatched journal evidence never exempt own actions',async()=>{
  const mutations=[
    f=>{f.entry.reason+=' ';},
    f=>{f.entry.reason='Spectrum Security owner-approved restore not-an-incident';},
    f=>{f.entry.reason=null;},
    f=>{f.rows.length=0;},
    f=>{f.row.guild_id='another-guild';},
    f=>{f.row.actor_id='another-recipient';},
    f=>{f.row.role_id='another-role';},
    f=>{f.row.incident_id='another-incident';},
    f=>{f.row.status='applied';},
    f=>{f.row.status='review';},
    f=>{f.row.updated_ms='not-a-timestamp';},
    f=>{f.entry.targetId='another-recipient';},
    f=>{f.entry.executorId='another-executor';},
    f=>{f.entry.createdTimestamp++;},
    f=>{f.event.details.selfExecutor=false;}
  ];
  for(const mutate of mutations) {
    const f=fixture();mutate(f);
    assert.equal(await isExpectedSelfRestore(f.event,f.entry,f.db),false);
  }
});

test('every raw added role needs corroboration and mixed role modifications are not exempt',async()=>{
  for(const mutate of [
    f=>{f.entry.changes[0].new.push({id:otherRoleId});},
    f=>{f.entry.changes[0].new.push({name:'unknown-role'});},
    f=>{f.entry.changes.push({key:'$remove',new:[{id:otherRoleId}]});},
    f=>{f.entry.changes.push({key:'permissions',new:'8'});},
    f=>{f.entry.changes=[];},
    f=>{f.entry.changes[0].new='malformed';},
    f=>{f.event.details.roleIds=['unrelated-normalized-role'];}
  ]) {
    const f=fixture();mutate(f);
    assert.equal(await isExpectedSelfRestore(f.event,f.entry,f.db),false);
  }
  const f=fixture();f.entry.changes[0].new.push({id:otherRoleId});
  f.rows.push({...f.row,role_id:otherRoleId});
  assert.equal(await isExpectedSelfRestore(f.event,f.entry,f.db),true);
});

test('self role-definition edits, destructive actions and other executors cannot use restore exemptions',async()=>{
  for(const change of [
    {action:AuditLogEvent.RoleUpdate,changes:[{key:'permissions',old:'0',new:'8'}]},
    {action:AuditLogEvent.ChannelDelete,changes:[]},
    {executorId:'another-bot'}
  ]) {
    const f=fixture();Object.assign(f.entry,change);
    const event=normalizeAuditEntry(f.entry,f.guild,botId,now);
    assert.ok(event);assert.equal(await isExpectedSelfRestore(event,f.entry,f.db),false);
    assert.equal(f.queries.length,0);
  }
});

test('self restore corroboration runs inside the urgent guild lock and expected calls are suppressed',async()=>{
  const f=fixture(),order=[];
  let locked=false;
  const original=f.db.execute;
  f.db.execute=async(...args)=>{assert.equal(locked,true);order.push('journal');return original(...args);};
  await handleAuditEntry(f.entry,f.guild,{
    now:()=>now,
    withGuildLock:async(id,callback,options)=>{
      assert.equal(id,guildId);assert.equal(options.priority,100);
      locked=true;order.push('lock');try{return await callback(f.db);}finally{locked=false;order.push('unlock');}
    },
    processDefenseSignal:async()=>{throw new Error('Expected restore must not enter detection');}
  });
  assert.deepEqual(order,['lock','journal','unlock']);
});

test('a copied restore reason without a matching journal still enters own-bot detection',async()=>{
  const f=fixture();f.rows.length=0;
  const processed=[];
  await handleAuditEntry(f.entry,f.guild,{now:()=>now,withGuildLock:async(id,callback)=>callback(f.db),
    processDefenseSignal:async(guild,event,db)=>{assert.equal(db,f.db);processed.push(event);}});
  assert.equal(processed.length,1);assert.equal(processed[0].actorId,botId);
  assert.equal(processed[0].details.selfExecutor,true);
});

test('own-bot incident notifications require out-of-band token reset in observe and enforce modes',async()=>{
  for(const mode of ['observe','enforce']) {
    const f=fixture(),messages=[],order=[];
    const event=normalizeAuditEntry({...f.entry,action:AuditLogEvent.ChannelDelete,changes:[]},f.guild,botId,now);
    const incident={id:incidentId,actorId:botId,mode,kind:'nuke',reasons:['Attributed destructive burst']};
    await processDefenseSignal(f.guild,event,f.db,{
      recordSignal:async()=>{order.push('incident-and-hold');return [incident];},
      containActor:async(guild,incident)=>{
        assert.deepEqual(order,['incident-and-hold']);order.push('containment-blocked');
        assert.equal((await planContainment(guild,incident.actorId)).blocked,'self_action');
        return 'Self containment blocked.';
      },
      defenseConfig:async()=>({policy:{}}),
      notifyDefense:async(guild,message)=>messages.push(message)
    });
    assert.equal(messages.length,1);
    assert.match(messages[0],/own bot identity/);assert.match(messages[0],/cannot reliably contain/);
    assert.match(messages[0],/reset the bot token out of band/);assert.match(messages[0],/does not revoke credentials/);
    assert.equal(order.length,mode==='enforce'?2:1);
  }
});
