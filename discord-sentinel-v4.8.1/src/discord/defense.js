import { AuditLogEvent, PermissionFlagsBits } from 'discord.js';
import { withGuildLock } from '../defense-lock.js';
import { auditEvent, getPool } from '../db.js';
import {recoverAttack} from '../recovery/automatic.js';
import {countAudit} from '../security/window.js';
import { defenseConfig, recordSignal, planRoleActions, incidentActions, actionState, jsonValue } from '../defense-store.js';
import { normalizeAuditEntry, normalizeJoin, planContainment, roleStillMatches } from './defense-adapter.js';
import { log } from '../logger.js';
import {redactSecrets} from '../core/secrets.js';
import { sendSecurityAlert } from '../alerts/dispatcher.js';
import { checkJoinName } from './name-filter-response.js';
import {isExpectedRecoveryAudit} from '../recovery/corroborate.js';
import {loadConfig} from '../config.js';
import {quarantineMember} from '../security/quarantine.js';
import {isQuarantined} from '../verification-store.js';
import {banAttackingBot,isExpectedSelfBan} from './bot-ban.js';
import {isExpectedChannelCreate} from './expected-channel-create.js';

const pendingLogReceipts=new Map();
async function waitForLogReceipt(event,entry,guild,services) {
  const match=event?.details?.selfExecutor===true&&event.kind==='channel_create'&&
    typeof entry.reason==='string'&&/^(?:Sentinel|Spectrum Security) log setup ([0-9a-f-]{36}) (__parent|[a-z]+)$/.exec(entry.reason);
  if(!match)return;
  const key=`${guild.id}:${match[1]}`;
  if(pendingLogReceipts.has(key))return pendingLogReceipts.get(key);
  if(pendingLogReceipts.size>=64)return;
  // Gateway audit delivery can beat the successful REST response. Wait briefly
  // outside the defense lock so the matching creation receipt can commit. The
  // later exemption still requires its exact persisted target and owner.
  const work=(async()=>{
    for(let attempt=0;attempt<4;attempt++) {
      const [[row]]=await (services.getPool||getPool)().execute(`SELECT status,channel_id FROM guild_log_channel_plans
        WHERE guild_id=? AND id=? AND category=? LIMIT 1`,[guild.id,match[1],match[2]]);
      if(!row||row.status!=='running'||row.channel_id)return;
      if(attempt<3)await (services.waitForReceipt||((ms)=>new Promise(resolve=>setTimeout(resolve,ms))))(100*(2**attempt));
    }
  })();
  pendingLogReceipts.set(key,work);
  try {await work;}finally {pendingLogReceipts.delete(key);}
}

export async function notifyDefense(guild, text, policy) {
  log('warn','defense_alert',{guildId:guild.id,message:text});
  await sendSecurityAlert(guild,'antinuke',text,{fallbackChannelId:policy?.alertChannelId});
}

export async function applyRoleActions(guild, incident, actions, db, services = {}) {
  const setState = services.actionState || actionState;
  for (const action of actions) {
    // A running call may have succeeded before a process crash. Never guess its
    // outcome or restore privileges automatically; the owner reviews the journal.
    if (action.status !== 'planned') continue;
    try {
      const plan = await (services.planContainment || planContainment)(guild, incident.actorId);
      if (plan.blocked) throw new Error(plan.blocked);
      const role = guild.roles.cache.get(action.role_id);
      if (!roleStillMatches(role,action.snapshot) || !plan.roles.some(r=>r.id===role.id)) {
        throw new Error('Role changed since containment was planned');
      }
      if (plan.member.joinedTimestamp !== action.snapshot.membershipMs) throw new Error('Actor membership changed');
      await setState(action.id,'running',db);
      await plan.member.roles.remove(role.id,`Spectrum Security containment ${incident.id}`);
      await setState(action.id,'applied',db);
    } catch (error) {
      // Do not retry failed or ambiguous mutations in a loop.
      await setState(action.id,'review',db,error.message);
      log('error','containment_needs_review',{guildId:guild.id,incidentId:incident.id,actionId:action.id,error:error.message});
    }
  }
}

export async function containActor(guild, incident, db) {
  const existing = await incidentActions(guild.id,incident.id,db);
  if (existing.length) {
    await applyRoleActions(guild,incident,existing,db);
    return;
  }
  const plan = await planContainment(guild,incident.actorId);
  if (plan.blocked) {
    await auditEvent(guild.id,incident.actorId,'containment_blocked',{incidentId:incident.id,reason:plan.blocked});
    return `Containment needs owner review: ${plan.blocked}.`;
  }
  const removedIds = new Set(plan.roles.map(role=>role.id));
  const remainingRoleIds = [...plan.member.roles.cache.keys()].filter(id=>!removedIds.has(id)).sort();
  const snapshots = plan.roles.map(role=>({...role,membershipMs:plan.member.joinedTimestamp,remainingRoleIds}));
  const actions = await planRoleActions(incident,snapshots,db);
  await applyRoleActions(guild,incident,actions,db);
  const result = await incidentActions(guild.id,incident.id,db);
  return `Role removals: ${result.filter(a=>a.status==='applied').length}/${result.length}; inspect the action journal before recovery.`;
}

export async function processDefenseSignal(guild, event, db, services = {}) {
  if (!event) return;
  const incidents = await (services.recordSignal || recordSignal)(event,db);
  for (const incident of incidents) {
    if(incident.responseRecheck===true) {
      // A fresh qualifying signal can revisit a pure preflight refusal. This
      // path never repeats role/quarantine actions or an uncertain ban request.
      if(incident.guildId!==guild.id||incident.kind!=='nuke'||incident.ruleId!=='nuke.actor-burst'||
          incident.mode!=='enforce'||incident.actorId!==event.actorId||incident.triggerEventId!==event.id) {
        log('error','invalid_ban_recheck_context',{guildId:guild.id,incidentId:incident.id});continue;
      }
      let result;
      try {result=await (services.banAttackingBot||banAttackingBot)(guild,incident,db);}
      catch(error) {result={status:'review',message:String(redactSecrets(String(error.message))).slice(0,300)};}
      try {
        await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
          [guild.id,incident.actorId,'attacker_ban_recheck_result',JSON.stringify({incidentId:incident.id,
            triggerEventId:event.id,status:result.status,actionId:result.actionId||null,
            message:String(redactSecrets(String(result.message||''))).slice(0,500)})]);
      } catch(error) {log('error','ban_recheck_result_journal_failed',{guildId:guild.id,incidentId:incident.id,error:error.message});}
      if(result.status==='applied') {
        const conf=await (services.defenseConfig||defenseConfig)(guild.id,db);
        await (services.notifyDefense||notifyDefense)(guild,`**Spectrum Security attacker ban confirmed after fresh evidence**\n`+
          `Incident: ${incident.id}\nActor: ${incident.actorId}\nFresh score: ${incident.score}\n${result.message}`,conf?.policy);
      }
      continue;
    }
    let outcome = 'Observe mode: no containment applied.';
    if (incident.mode === 'enforce') {
      outcome = 'New verification grants are held until the owner releases them.';
      if (incident.kind === 'nuke' && incident.actorId) {
        let banned=false;
        try {
          const result=await (services.banAttackingBot||banAttackingBot)(guild,incident,db);
          outcome+='\n'+result.message;banned=result.status==='applied';
        } catch(error) {
          log('error','attacking_bot_ban_needs_review',{guildId:guild.id,incidentId:incident.id,error:error.message});
          outcome+='\nBot ban needs owner review; inspect the action journal.';
        }
        if(!banned) {
          try { outcome += '\n'+(await (services.containActor || containActor)(guild,incident,db) || 'Inspect containment journal.'); }
          catch (error) {
            log('error','containment_failed',{guildId:guild.id,incidentId:incident.id,error:error.message});
            outcome += '\nContainment failed; owner action required.';
          }
          if(incident.actorId!==guild.client?.user?.id && incident.actorId!==guild.ownerId) {
            try {
              const [[gate]]=await db.execute('SELECT quarantine_enabled FROM guild_security WHERE guild_id=?',[guild.id]);
              if(gate?.quarantine_enabled) {
                const result=await quarantineMember(guild,incident.actorId,{actorId:guild.client.user.id,source:'antinuke',caseId:incident.id,db});
                outcome+=`\nQuarantine: ${result.status||result.kind||'recorded'}; inspect /security quarantine-status.`;
              }
            } catch(error) {log('error','antinuke_quarantine_needs_review',{guildId:guild.id,incidentId:incident.id,error:error.message});outcome+='\nQuarantine needs owner review.';}
          }
        }
      }
    }
    if (incident.actorId === guild.client?.user?.id || event.details?.selfExecutor === true) {
      outcome += '\n**Suspicious activity is attributed to Spectrum Security’s own bot identity.** Spectrum Security cannot reliably contain its own compromised identity. Investigate immediately; stop the deployment and reset the bot token out of band in the Discord Developer Portal, then update the deployment secret. This alert does not revoke credentials.';
    }
    const conf = await (services.defenseConfig || defenseConfig)(guild.id,db);
    await (services.notifyDefense || notifyDefense)(guild,`**Spectrum Security ${incident.kind} incident** · ${incident.mode}\nID: ${incident.id}\n`+
      `${incident.reasons.join('\n')}\n${outcome}`,conf?.policy);
  }
}

// A reason string is attacker-controlled when a bot token is stolen. Suppress
// only the exact owner-approved role restore also corroborated by our database,
// with the same guild, recipient, roles, incident and narrow execution timestamp.
export async function isExpectedSelfRestore(event, entry, db) {
  if (event?.details?.selfExecutor !== true || event.kind !== 'privilege_grant' ||
      event.details.auditAction !== AuditLogEvent.MemberRoleUpdate || entry?.action !== AuditLogEvent.MemberRoleUpdate ||
      !Number.isSafeInteger(entry.createdTimestamp) || event.occurredAt !== entry.createdTimestamp ||
      (entry.executorId ?? entry.executor?.id) !== event.actorId ||
      (entry.targetId ?? entry.target?.id) !== event.targetId || event.details.recipientId !== event.targetId) return false;
  if (typeof entry.reason !== 'string') return false;
  const reason = /^(?:Sentinel|Spectrum Security) owner-approved restore ([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/.exec(entry.reason);
  if (!reason || !Array.isArray(entry.changes) || !entry.changes.length) return false;
  const added = [];
  for (const change of entry.changes) {
    // A restore adds roles. Mixed removals or any other changed fields have no
    // exemption, even when the reason and a subset of additions look legitimate.
    if (change?.key !== '$add' || !Array.isArray(change.new) || !change.new.length) return false;
    for (const role of change.new) {
      if (typeof role?.id !== 'string' || !role.id) return false;
      added.push(role.id);
    }
  }
  const roleIds = [...new Set(added)];
  if (!roleIds.length || roleIds.length > 25 || !Array.isArray(event.details.roleIds) ||
      !event.details.roleIds.length || !event.details.roleIds.every(id => roleIds.includes(id))) return false;
  const incidentId = reason[1];
  const occurredAt = entry.createdTimestamp;
  const [rows] = await db.execute(`SELECT incident_id,guild_id,actor_id,role_id,status,updated_ms
    FROM defense_actions WHERE guild_id=? AND actor_id=? AND incident_id=?
    AND status IN ('restoring','restored') AND updated_ms BETWEEN ? AND ? LIMIT 25`,
    [event.guildId,event.targetId,incidentId,occurredAt-30_000,occurredAt+30_000]);
  return roleIds.every(roleId => rows.some(row => row.guild_id === event.guildId && row.actor_id === event.targetId &&
    row.incident_id === incidentId && row.role_id === roleId && ['restoring','restored'].includes(row.status) &&
    Number.isSafeInteger(Number(row.updated_ms)) && Math.abs(Number(row.updated_ms)-occurredAt) <= 30_000));
}

export async function handleAuditEntry(entry,guild,services={}) {
  const now=services.now?.() ?? Date.now();
  let event = normalizeAuditEntry(entry,guild,guild.client.user.id,now);
  const needsGate=[AuditLogEvent.ChannelOverwriteDelete,AuditLogEvent.ChannelOverwriteUpdate].includes(entry.action);
  if (!event && !needsGate) return;
  let burst=false;
  if(event && !services.processDefenseSignal) {
    try {
      const hit=await countAudit(event);
      burst=hit?.actor>=2||hit?.guild>=5;
      if(hit?.actor===2||hit?.guild===5)log('info','audit_burst_60s',{guildId:guild.id,...hit});
    } catch {log('warn','redis_window_failed',{guildId:guild.id});}
  }
  try {await waitForLogReceipt(event,entry,guild,services);}
  catch(error) {log('warn','log_creation_receipt_unavailable',{guildId:guild.id,error:error.message});}
  await (services.withGuildLock || withGuildLock)(guild.id,async db=>{
    if(needsGate) {
      const [[config]]=await db.execute('SELECT unverified_role_id FROM guild_security WHERE guild_id=?',[guild.id]);
      event=normalizeAuditEntry(entry,guild,guild.client.user.id,now,{unverifiedRoleId:config?.unverified_role_id});
      if(!event) return;
    }
    if (await isExpectedSelfRestore(event,entry,db)) return;
    if (await isExpectedSelfBan(event,entry,db)) return;
    if(event.details?.selfExecutor===true) {
      try {
        const keys=services.recoveryKeys || (process.env.RECOVERY_ENABLED==='true'?loadConfig().recoveryKeys:null);
        if(await isExpectedChannelCreate(event,entry,guild,db,{recoveryKeys:keys}))return;
        if(keys && await isExpectedRecoveryAudit(event,entry,db,keys)) return;
      } catch(error) {
        // An invalid copied reason or failed journal lookup cannot suppress the
        // original suspicious action. Continue ordinary detection.
        log('warn','recovery_audit_not_corroborated',{guildId:guild.id,error:error.message});
      }
    }
    await (services.processDefenseSignal || processDefenseSignal)(guild,event,db);
    if(event&&!services.processDefenseSignal)recoverAttack(guild,event,burst);
  },{priority:100});
}
export async function handleDefenseJoin(member,db) {
  const conf = await defenseConfig(member.guild.id,db);
  if (!conf) return;
  await processDefenseSignal(member.guild,normalizeJoin(member,conf.policy.youngAccountDays),db);
  // After, and independent of, join-burst processing; checkJoinName never throws.
  await checkJoinName(member,conf,db);
}

// Resume plans which were committed before a restart. Calls left 'running' are
// deliberately retained for manual review, because their REST outcome is unknown.
export async function reconcileDefense(client) {
  const [rows] = await getPool().execute(`SELECT DISTINCT i.* FROM defense_incidents i
    JOIN defense_actions a ON a.incident_id=i.id WHERE i.status='open' AND i.mode='enforce'
    AND a.status='planned' ORDER BY i.created_ms LIMIT 10`);
  for (const row of rows) {
    await withGuildLock(row.guild_id,async db=>{
      const conf = await defenseConfig(row.guild_id,db);
      const [[current]]=await db.execute('SELECT * FROM defense_incidents WHERE guild_id=? AND id=?',[row.guild_id,row.id]);
      if (!conf?.hold || conf.policy.mode !== 'enforce' || current?.status!=='open' || current.mode!=='enforce') return;
      const guild = await client.guilds.fetch(row.guild_id);
      await containActor(guild,jsonValue(current.evidence),db);
    });
  }
}

export async function restoreAction(guild,actionId,db) {
  const [[action]] = await db.execute(`SELECT a.*,i.status AS incident_status FROM defense_actions a
    JOIN defense_incidents i ON i.id=a.incident_id WHERE a.guild_id=? AND a.id=?`,[guild.id,actionId]);
  if (!action) return 'Action not found in this server.';
  if (action.incident_status !== 'resolved') return 'Resolve the incident before restoring privileges.';
  if (action.status !== 'applied') return `Action is ${action.status}; only confirmed applied removals can be restored. Review uncertain calls manually in Discord.`;
  if(await isQuarantined(guild.id,action.actor_id,db)) return 'Release and review this member’s quarantine before restoring privileged roles.';
  const snapshot = jsonValue(action.snapshot);
  await guild.roles.fetch();
  const member = await guild.members.fetch({user:action.actor_id,force:true});
  const [[gate]]=await db.execute('SELECT quarantine_role_id FROM guild_security WHERE guild_id=?',[guild.id]);
  if(gate?.quarantine_role_id&&member.roles.cache.has(gate.quarantine_role_id))
    return 'Remove and review this member’s quarantine before restoring privileged roles.';
  const me = await guild.members.fetchMe({force:true});
  const role = guild.roles.cache.get(action.role_id);
  if (!member.manageable || member.roles.highest.comparePositionTo(me.roles.highest)>=0 ||
      !me.permissions.has(PermissionFlagsBits.ManageRoles) || !role?.editable || role.managed ||
      !roleStillMatches(role,snapshot)) return 'Role permissions or hierarchy changed; manual review required.';
  if (member.joinedTimestamp !== snapshot.membershipMs) return 'Membership changed; manual review required.';
  const actions = await incidentActions(guild.id,action.incident_id,db);
  const expected = [...new Set([...snapshot.remainingRoleIds,...actions.filter(a=>a.status==='restored').map(a=>a.role_id)])].sort();
  const current = [...member.roles.cache.keys()].sort();
  if (JSON.stringify(expected)!==JSON.stringify(current)) return 'Member roles changed since containment; manual review required.';
  await actionState(action.id,'restoring',db);
  try {
    await member.roles.add(role.id,`Spectrum Security owner-approved restore ${action.incident_id}`);
    await actionState(action.id,'restored',db);
    return 'Role restored. Review the member and release the verification hold separately when ready.';
  } catch(error) {
    await actionState(action.id,'review',db,error.message);
    throw error;
  }
}
