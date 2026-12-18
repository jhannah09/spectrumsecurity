import {PermissionFlagsBits as P,ChannelType} from 'discord.js';
import {captureGuildSnapshot} from './capture.js';
import {buildRestorePlan} from './plan.js';
import {saveSnapshot,getSnapshot,createRestorePlan,getRestorePlan,setReferenceReport} from './store.js';
import {guildConfig,invalidateGuild} from '../db.js';
import {defenseConfig,savePolicy} from '../defense-store.js';
import {listAlertRoutes} from '../alerts/dispatcher.js';
import {validateGateRoles} from '../discord/verification.js';
import {preserveMembershipSafety} from './gate-safety.js';

export async function requireRecoveryOwner(guild,actorId) {
  if(!guild?.fetch) throw new Error('Recovery is available only inside a server');
  const fresh=await guild.fetch();
  if(fresh.id!==guild.id||fresh.ownerId!==actorId) throw new Error('Only the current server owner can use recovery');
  return fresh;
}
export async function captureSentinelReferences(db,guildId) {
  const [[gate]]=await db.execute(`SELECT enabled,unverified_role_id,verified_role_id,verification_channel_id,alert_channel_id,quarantine_role_id,quarantine_channel_id,quarantine_enabled
    FROM guild_security WHERE guild_id=?`,[guildId]);
  const [routes]=await db.execute('SELECT category,channel_id FROM guild_alert_channels WHERE guild_id=?',[guildId]);
  const [logs]=await db.execute('SELECT category,channel_id,parent_id FROM guild_log_channels WHERE guild_id=?',[guildId]);
  const defense=await defenseConfig(guildId,db);
  return {gate:gate||null,routes,logs,defenseAlertId:defense?.policy.alertChannelId||null};
}
/** A safety snapshot is immutable and committed before the reviewed plan. */
export async function prepareRecovery(db,guild,snapshotId,actorId,options,keyring) {
  const fresh=await requireRecoveryOwner(guild,actorId);
  const saved=await getSnapshot(db,guild.id,snapshotId,keyring);
  const current=await captureGuildSnapshot(fresh,actorId);
  const plan=buildRestorePlan(saved.snapshot,current,options);
  plan.sentinelReferences=await captureSentinelReferences(db,guild.id);
  preserveMembershipSafety(plan,current,plan.sentinelReferences.gate);
  const safety=await saveSnapshot(db,current,actorId,'Safety baseline before restore plan',keyring);
  const record=await createRestorePlan(db,guild.id,snapshotId,actorId,plan,keyring,{safetySnapshotId:safety.id});
  return {...record,safetySnapshotId:safety.id,counts:actionCounts(plan.actions),warnings:plan.warnings,unsupported:plan.unsupported};
}
export function actionCounts(actions) {
  return actions.reduce((counts,action)=>(counts[action.status]=(counts[action.status]||0)+1,counts),{});
}
export function recoveryReport(record) {
  return {format:'sentinel-recovery-report',version:1,planId:record.id,guildId:record.guildId,status:record.status,
    snapshotId:record.snapshotId,safetySnapshotId:record.safetySnapshotId,createdAt:record.createdAt,expiresAt:record.expiresAt,
    options:record.plan.options,counts:actionCounts(record.actions),warnings:record.plan.warnings,
    unsupported:record.plan.unsupported,referenceRepair:record.referenceReport,
    actions:record.plan.actions.map(action=>({...action,result:record.actions.find(row=>row.id===action.id)})),
    mappings:record.mappings};
}

/** Remap only this bot's references which still equal their reviewed preimage.
 * Never assign recovered roles to members or restore protection policy itself. */
export async function repairSentinelReferences(db,guild,planId,actorId,keyring,services={}) {
  const fresh=await requireRecoveryOwner(guild,actorId);
  const record=await (services.getRestorePlan||getRestorePlan)(db,guild.id,planId,keyring);
  if(record.status!=='completed') return [{status:'deferred',reason:'Restore plan is not complete'}];
  if(record.referenceReport) return record.referenceReport;
  const before=record.plan.sentinelReferences;
  if(!before) return [];
  const mapped=(kind,id)=>record.mappings.find(row=>row.kind===kind&&row.oldId===id&&row.newId&&row.newId!==id&&row.status==='created')?.newId;
  const roles=await fresh.roles.fetch(),me=await fresh.members.fetchMe({force:true}),results=[];
  const checkedChannels=new Map();
  async function channel(id,{privateStaff=false,category=false}={}) {
    let value=checkedChannels.get(id);
    if(!value) {value=await fresh.channels.fetch(id,{force:true});checkedChannels.set(id,value);}
    if(!value||value.guildId!==fresh.id) throw new Error('Recovered channel is unavailable');
    if(category) {if(value.type!==ChannelType.GuildCategory) throw new Error('Recovered parent is not a category');return value;}
    if(value.type!==ChannelType.GuildText) throw new Error('Recovered bot reference requires a standard text channel');
    if(!value.permissionsFor(me)?.has([P.ViewChannel,P.SendMessages])) throw new Error('Bot cannot use the recovered channel');
    if(privateStaff) {
      const everyone=value.permissionsFor(fresh.roles.everyone);
      if(!everyone||everyone.has(P.ViewChannel)) throw new Error('Recovered alert destination is not private');
    }
    return value;
  }
  const [[currentGate]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guild.id]);
  const gatePatch=[];
  if(before.gate&&currentGate) {
    for(const field of ['unverified_role_id','verified_role_id','verification_channel_id','alert_channel_id','quarantine_role_id','quarantine_channel_id']) {
      const oldId=before.gate[field],kind=field.endsWith('role_id')?'role':'channel',newId=mapped(kind,oldId);
      if(!newId) continue;
      try {
        if(currentGate[field]!==oldId) throw new Error('Configuration changed after planning; preserved current value');
        if(kind==='role') {
          if(field==='quarantine_role_id') {
            const role=roles.get(newId);
            if(!role||role.managed||!role.editable||role.permissions.bitfield!==0n||role.id===fresh.id||
                [currentGate.unverified_role_id,currentGate.verified_role_id].includes(role.id)) throw new Error('Recovered quarantine role is not safe and empty');
            gatePatch.push({field,oldId,newId});continue;
          }
          const candidate={...currentGate,[field]:newId};
          // Validate the pair including any other role recreated in this plan.
          const other=field==='unverified_role_id'?'verified_role_id':'unverified_role_id';
          if(before.gate[other]===currentGate[other]) candidate[other]=mapped('role',currentGate[other])||currentGate[other];
          validateGateRoles(fresh,roles.get(candidate.unverified_role_id),roles.get(candidate.verified_role_id),{quarantineRoleId:currentGate.quarantine_role_id});
        } else await channel(newId,{privateStaff:['alert_channel_id','quarantine_channel_id'].includes(field)});
        gatePatch.push({field,oldId,newId});
      } catch(error) {results.push({reference:field,oldId,newId,status:'conflict',reason:error.message});}
    }
  }
  const routePatch=[];
  for(const route of before.routes||[]) {
    const newId=mapped('channel',route.channel_id);if(!newId) continue;
    try {await channel(newId,{privateStaff:true});routePatch.push({...route,newId});}
    catch(error) {results.push({reference:`route:${route.category}`,oldId:route.channel_id,newId,status:'conflict',reason:error.message});}
  }
  const logPatch=[];
  for(const log of before.logs||[]) {
    const newId=mapped('channel',log.channel_id),parentId=mapped('channel',log.parent_id)||log.parent_id;
    if(!newId&&!mapped('channel',log.parent_id)) continue;
    try {await channel(newId||log.channel_id,{privateStaff:true});await channel(parentId,{category:true});logPatch.push({...log,newId:newId||log.channel_id,parentId});}
    catch(error) {results.push({reference:`log:${log.category}`,status:'conflict',reason:error.message});}
  }
  const defense=await (services.defenseConfig||defenseConfig)(guild.id,db),nextAlert=mapped('channel',before.defenseAlertId);
  let defensePatch=null;
  if(nextAlert) {
    try {
      if(defense?.policy.alertChannelId!==before.defenseAlertId) throw new Error('Defense alert configuration changed; preserved current value');
      await channel(nextAlert,{privateStaff:true});defensePatch={oldId:before.defenseAlertId,newId:nextAlert};
    } catch(error) {results.push({reference:'defense-alert',status:'conflict',reason:error.message});}
  }
  await db.beginTransaction();
  try {
    for(const patch of gatePatch) {
      // Field names above are a fixed allowlist, never user input.
      const [result]=await db.execute(`UPDATE guild_security SET ${patch.field}=? WHERE guild_id=? AND ${patch.field}=?`,[patch.newId,guild.id,patch.oldId]);
      results.push({reference:patch.field,oldId:patch.oldId,newId:patch.newId,status:result.affectedRows===1?'repaired':'conflict'});
      if(result.affectedRows===1&&patch.field==='quarantine_role_id') {
        const [cases]=await db.execute(`UPDATE quarantined_members SET role_id=? WHERE guild_id=? AND role_id=? AND status<>'released'`,[patch.newId,guild.id,patch.oldId]);
        results.push({reference:'active-quarantines',status:'reapplication-required',count:cases.affectedRows,
          reason:'The bounded quarantine worker will reapply the safe restriction role; no ordinary member roles were restored'});
      }
    }
    for(const patch of routePatch) {
      const [[exists]]=await db.execute('SELECT channel_id FROM guild_alert_channels WHERE guild_id=? AND category=? AND channel_id=? FOR UPDATE',[guild.id,patch.category,patch.channel_id]);
      if(!exists) {results.push({reference:`route:${patch.category}`,status:'preserved-owner-removal'});continue;}
      await db.execute('INSERT IGNORE INTO guild_alert_channels (guild_id,category,channel_id) VALUES (?,?,?)',[guild.id,patch.category,patch.newId]);
      await db.execute('DELETE FROM guild_alert_channels WHERE guild_id=? AND category=? AND channel_id=?',[guild.id,patch.category,patch.channel_id]);
      results.push({reference:`route:${patch.category}`,oldId:patch.channel_id,newId:patch.newId,status:'repaired'});
    }
    for(const patch of logPatch) {
      const [result]=await db.execute(`UPDATE guild_log_channels SET channel_id=?,parent_id=?
        WHERE guild_id=? AND category=? AND channel_id=? AND parent_id=?`,
        [patch.newId,patch.parentId,guild.id,patch.category,patch.channel_id,patch.parent_id]);
      results.push({reference:`log:${patch.category}`,status:result.affectedRows===1?'repaired':'conflict'});
    }
    if(defensePatch) {
      const [result]=await db.execute(`UPDATE defense_guilds SET policy=JSON_SET(policy,'$.alertChannelId',?),updated_ms=?
        WHERE guild_id=? AND JSON_UNQUOTE(JSON_EXTRACT(policy,'$.alertChannelId'))=?`,
        [defensePatch.newId,Date.now(),guild.id,defensePatch.oldId]);
      results.push({reference:'defense-alert',status:result.affectedRows===1?'repaired':'conflict'});
    }
    await (services.setReferenceReport||setReferenceReport)(db,guild.id,planId,results,keyring);
    await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
      [guild.id,actorId,'recovery_references_repaired',JSON.stringify({planId,results})]);
    await db.commit();
  } catch(error) {await db.rollback();throw error;}
  invalidateGuild(guild.id);
  await (services.listAlertRoutes||listAlertRoutes)(guild.id,{refresh:true});
  return results;
}
