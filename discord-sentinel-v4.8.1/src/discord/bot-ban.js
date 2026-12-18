import {randomUUID} from 'node:crypto';
import {AuditLogEvent,PermissionFlagsBits as P} from 'discord.js';
import {defenseConfig,jsonValue} from '../defense-store.js';
import {isTrustedBelowThreshold} from '../core/defense-policy.js';
import {redactSecrets} from '../core/secrets.js';

const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ID=/^[1-9]\d{15,21}$/;
const safe=error=>String(redactSecrets(String(error?.message||error))).slice(0,200);
const reason=id=>`Spectrum Security confirmed bot ban ${id}`;
export class BanAuthorizationError extends Error {constructor(message,status='blocked'){super(message);this.status=status;}}

async function journal(db,guildId,actorId,type,details) {
  await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
    [guildId,actorId,type,JSON.stringify(details)]);
}
async function authorize(guild,incident,db,services) {
  const fresh=await guild.fetch();
  if(!fresh||fresh.id!==guild.id)throw new BanAuthorizationError('Fresh server identity is unavailable');
  const conf=await (services.defenseConfig||defenseConfig)(guild.id,db);
  const bansEnabled=conf?.policy?.banAttackingBots===true||conf?.policy?.banUserAttackers===true;
  if(conf?.policy?.mode!=='enforce'||!bansEnabled||!conf.hold)
    throw new BanAuthorizationError('Current enforcement, attacker-ban policy or verification hold does not authorize a ban',conf?.policy?.mode!=='enforce'||!bansEnabled?'disabled':'blocked');
  const [[row]]=await db.execute('SELECT * FROM defense_incidents WHERE guild_id=? AND id=?',[guild.id,incident.id]);
  if(!row||row.guild_id!==guild.id||row.id!==incident.id||row.rule_id!=='nuke.actor-burst'||
      row.actor_id!==incident.actorId||row.mode!=='enforce'||row.status!=='open')
    throw new BanAuthorizationError('Current incident does not corroborate the attacking executor');
  // Defense in depth: trust is evaluated when an incident is created, but the owner
  // may have trusted this account since. A trusted account is only banned when its
  // recorded score reached the raised trusted threshold.
  let stored=null;try {stored=jsonValue(row.evidence);} catch {/* unreadable evidence fails closed below */}
  if(isTrustedBelowThreshold(conf.policy,incident.actorId,incident.score??stored?.score))
    throw new BanAuthorizationError('Account is on the owner-trusted list and did not exceed its raised threshold; no ban was attempted');
  if(incident.actorId===fresh.ownerId||incident.actorId===fresh.client?.user?.id)
    throw new BanAuthorizationError('The server owner and Spectrum Security identity cannot be banned');
  await fresh.roles.fetch();
  const me=await fresh.members.fetchMe({force:true});
  if(!me?.permissions?.has(P.BanMembers))throw new BanAuthorizationError('Bot needs Ban Members');
  if(me.id===incident.actorId)throw new BanAuthorizationError('Spectrum Security cannot ban itself');
  const member=await fresh.members.fetch({user:incident.actorId,force:true});
  if(!member||member.id!==incident.actorId||member.guild?.id!==fresh.id||typeof member.user?.bot!=='boolean')
    throw new BanAuthorizationError('The confirmed executor is not a current identified member');
  const targetIsBot=member.user.bot;
  if(targetIsBot?conf.policy.banAttackingBots!==true:conf.policy.banUserAttackers!==true)
    throw new BanAuthorizationError(targetIsBot?'Confirmed bot bans are disabled':'User-account bans require explicit ban_users opt-in; account automation cannot be inferred from a user flag','disabled');
  if(!member.bannable||!member.roles?.highest||!me.roles?.highest||
      typeof member.roles.highest.comparePositionTo!=='function'||member.roles.highest.comparePositionTo(me.roles.highest)>=0)
    throw new BanAuthorizationError('Attacking account is not bannable below Spectrum Security in the role hierarchy');
  return {fresh,member,targetIsBot};
}
async function state(db,guildId,id,status,at,error=null,expected=null) {
  const [result]=await db.execute(`UPDATE defense_bot_actions SET status=?,last_error=?,updated_ms=?
    WHERE guild_id=? AND id=?${expected?' AND status=?':''}`,
    [status,error?String(error).slice(0,200):null,at,guildId,id,...(expected?[expected]:[])]);
  if(result.affectedRows!==1)throw new Error('Bot-ban journal transition could not be confirmed');
}

/** Caller holds the shared guild lock. Only an attributed actor-burst incident
 * may authorize one ban. Nonbot accounts additionally require explicit owner
 * policy opt-in; this does not classify an account as automated. An ambiguous
 * REST/DB outcome is never replayed. The legacy export/journal name is retained. */
export async function banAttackingBot(guild,incident,db,services={}) {
  if(!guild||!ID.test(guild.id)||!UUID.test(incident?.id||'')||incident.guildId!==guild.id||
      incident.kind!=='nuke'||incident.ruleId!=='nuke.actor-burst'||incident.mode!=='enforce'||!ID.test(incident.actorId||''))
    return {status:'blocked',message:'Bot ban not authorized: an attributed enforcement incident is required.'};
  return executeJournaledBan(guild,incident,db,authorize,services);
}

/** Shared durable execution only. A separately scoped authorization function
 * must freshly authorize both reads; callers cannot supply arbitrary incidents
 * through a Discord command. No running/review action is ever replayed. */
export async function executeJournaledBan(guild,incident,db,authorizeAccount,services={}) {
  if(!guild||!ID.test(guild.id)||!UUID.test(incident?.id||'')||incident.guildId!==guild.id||incident.mode!=='enforce'||
      !ID.test(incident.actorId||'')||typeof authorizeAccount!=='function'||
      !((incident.ruleId==='nuke.actor-burst'&&incident.kind==='nuke')||(incident.ruleId==='spam.message-rate'&&incident.kind==='spam')))
    return {status:'blocked',message:'Ban not authorized: a supported attributed enforcement incident is required.'};
  const now=services.now||Date.now;let action;
  try {
    const [[existing]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND incident_id=?',[guild.id,incident.id]);
    if(existing) {
      if(existing.actor_id!==incident.actorId||existing.guild_id!==guild.id||existing.incident_id!==incident.id||!UUID.test(existing.id))
        throw new Error('Bot-ban journal identity does not match the incident');
      if(existing.status==='applied')return {status:'applied',actionId:existing.id,message:`Attacking account ban was already confirmed. Action: ${existing.id}.`};
      if(existing.status!=='planned')return {status:'review',actionId:existing.id,message:`Bot ban requires owner review (${existing.status}); no automatic retry. Action: ${existing.id}.`};
      action=existing;
    }
    const authorization=await authorizeAccount(guild,incident,db,services);
    if(!action) {
      const at=now();if(!Number.isSafeInteger(at)||at<1)throw new Error('Invalid bot-ban journal clock');
      action={id:randomUUID(),incident_id:incident.id,guild_id:guild.id,actor_id:incident.actorId,status:'planned',created_ms:at,updated_ms:at};
      await db.beginTransaction();
      try {
        await db.execute(`INSERT INTO defense_bot_actions (id,incident_id,guild_id,actor_id,status,created_ms,updated_ms)
          VALUES (?,?,?,?,'planned',?,?)`,[action.id,incident.id,guild.id,incident.actorId,at,at]);
        await journal(db,guild.id,incident.actorId,'attacking_bot_ban_planned',{actionId:action.id,incidentId:incident.id,accountType:authorization.targetIsBot?'bot':'user',deleteMessageSeconds:0});
        await db.commit();
      } catch(error) {await db.rollback();throw error;}
    }
    // Roles, membership, owner, mode and incident state can change during the
    // first plan read. Recheck immediately before committing the REST intent.
    const {fresh,member,targetIsBot}=await authorizeAccount(guild,incident,db,services);
    await state(db,guild.id,action.id,'running',now(),null,'planned');
    await member.ban({deleteMessageSeconds:0,reason:reason(action.id)});
    const confirmed=await fresh.bans.fetch({user:incident.actorId,force:true,cache:false});
    if((confirmed?.user?.id??confirmed?.id)!==incident.actorId)throw new Error('Discord ban confirmation did not match the intended account');
    await state(db,guild.id,action.id,'applied',now(),null,'running');
    await journal(db,guild.id,incident.actorId,'attacking_bot_banned',{actionId:action.id,incidentId:incident.id,accountType:targetIsBot?'bot':'user',deleteMessageSeconds:0});
    return {status:'applied',actionId:action.id,message:`Attacking ${targetIsBot?'bot':'account'} banned; message history preserved. Action: ${action.id}.`};
  } catch(error) {
    const message=safe(error);
    // If an applied commit acknowledgement was lost, preserve its applied state
    // rather than erasing proof; only unfinished actions may become review.
    if(action) {
      try {await db.execute(`UPDATE defense_bot_actions SET status='review',last_error=?,updated_ms=?
        WHERE guild_id=? AND id=? AND status IN ('planned','running')`,[message,now(),guild.id,action.id]);} catch { /* Durable running intent still prevents replay. */ }
    }
    try {await journal(db,guild.id,incident.actorId,'attacking_bot_ban_needs_review',{actionId:action?.id||null,incidentId:incident.id,error:message});} catch { /* Database failure must not lead to another REST call. */ }
    return {status:action?'review':error instanceof BanAuthorizationError?error.status:'review',actionId:action?.id||null,
      message:`Bot ban needs owner review: ${message}${action?` Action: ${action.id}.`:'.'} No automatic retry.`};
  }
}

/** A reason prefix alone never suppresses own-bot detection. Bind a legitimate
 * ban audit to its durable target, incident and narrow running/applied clock. */
export async function isExpectedSelfBan(event,entry,db) {
  if(event?.details?.selfExecutor!==true||event.kind!=='member_ban'||event.details.auditAction!==AuditLogEvent.MemberBanAdd||
      entry?.action!==AuditLogEvent.MemberBanAdd||!Number.isSafeInteger(entry.createdTimestamp)||
      entry.createdTimestamp!==event.occurredAt||event.id!==`audit:${entry.id}`||
      (entry.executorId??entry.executor?.id)!==event.actorId||(entry.targetId??entry.target?.id)!==event.targetId||
      !ID.test(event.guildId||'')||!ID.test(event.actorId||'')||!ID.test(event.targetId||''))return false;
  const match=typeof entry.reason==='string'&&/^Spectrum Security confirmed bot ban ([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})$/i.exec(entry.reason);
  if(!match)return false;
  const [[row]]=await db.execute(`SELECT a.*,i.actor_id AS incident_actor_id,i.rule_id,i.mode,i.guild_id AS incident_guild_id
    FROM defense_bot_actions a JOIN defense_incidents i ON i.id=a.incident_id
    WHERE a.guild_id=? AND a.id=? AND a.actor_id=? AND a.status IN ('running','applied')
      AND a.updated_ms BETWEEN ? AND ? LIMIT 1`,
    [event.guildId,match[1],event.targetId,entry.createdTimestamp-30_000,entry.createdTimestamp+30_000]);
  return Boolean(row&&row.id===match[1]&&row.guild_id===event.guildId&&row.actor_id===event.targetId&&
    row.incident_guild_id===event.guildId&&row.incident_actor_id===event.targetId&&['nuke.actor-burst','spam.message-rate'].includes(row.rule_id)&&
    row.mode==='enforce'&&['running','applied'].includes(row.status)&&Number.isSafeInteger(Number(row.updated_ms))&&
    Math.abs(Number(row.updated_ms)-entry.createdTimestamp)<=30_000);
}
