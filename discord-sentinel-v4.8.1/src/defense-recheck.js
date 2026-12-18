import {evaluateDefense,validatePolicy,maxWindowMs} from './core/defense-policy.js';

const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ID=/^[1-9]\d{15,21}$/;
export const BAN_RECHECK_LIMITS=Object.freeze({cooldownMs:5000,incidentPerMinute:3,guildPerMinute:12});
const count=value=>{
  if(!['string','number'].includes(typeof value))return null;
  if(typeof value==='string'&&!value.trim())return null;
  const parsed=Number(value);return Number.isSafeInteger(parsed)&&parsed>=0?parsed:null;
};

function successorLineage(incident,actorId) {
  const base=`nuke.actor-burst:${actorId}`;
  if(incident.scope_key===base)return {base:true};
  if(typeof incident.scope_key!=='string'||!incident.scope_key.startsWith(`${base}:after:`))return null;
  const actionId=incident.scope_key.slice(base.length+7);
  if(!UUID.test(actionId))return null;
  let details;
  try {details=typeof incident.evidence==='string'?JSON.parse(incident.evidence):incident.evidence;}catch {return null;}
  if(!details||typeof details!=='object'||Array.isArray(details)||
      typeof details.previousIncidentId!=='string'||!UUID.test(details.previousIncidentId)||
      details.previousIncidentId===incident.id||details.previousActionId!==actionId||
      !Number.isSafeInteger(details.previousAppliedAt)||details.previousAppliedAt<1)return null;
  return {base:false,previousIncidentId:details.previousIncidentId,previousActionId:actionId,
    previousAppliedAt:details.previousAppliedAt};
}

function actorEvidenceIds(evidence,event,policy,evaluatedAt) {
  const seen=new Set(),result=[],earliest=evaluatedAt-maxWindowMs(policy);
  for(const item of [event,...evidence]) {
    if(!item||item.guildId!==event.guildId||item.actorId!==event.actorId||item.kind==='member_join'||
      typeof item.id!=='string'||!item.id.length||item.id.length>100||seen.has(item.id)||
      !Number.isSafeInteger(item.occurredAt)||item.occurredAt<earliest||item.occurredAt>evaluatedAt)continue;
    // Validate using the same normalized-event contract as the actual rule.
    try {evaluateDefense([],item,policy,evaluatedAt);}catch {continue;}
    seen.add(item.id);result.push(item.id);if(result.length===100)break;
  }
  return result;
}

/** Caller already owns the shared guild lock and recordSignal transaction.
 * An existing incident remains immutable. Only a NEW persisted qualifying
 * signal may claim another preflight check when no ban has ever been planned.
 * The claim must commit before any Discord call. No journaled ban is retried.
 */
export async function claimBanRecheck(db,{event,finding,incident,config,evidence,evaluatedAt}={}) {
  if(!event||typeof event.guildId!=='string'||!ID.test(event.guildId)||
      typeof event.actorId!=='string'||!ID.test(event.actorId)||
      !incident||typeof incident.id!=='string'||!UUID.test(incident.id)||incident.guild_id!==event.guildId||
      incident.actor_id!==event.actorId||incident.rule_id!=='nuke.actor-burst'||
      incident.mode!=='enforce'||incident.status!=='open'||
      config?.hold!==true||config.policy?.mode!=='enforce'||
      !(config.policy.banAttackingBots===true||config.policy.banUserAttackers===true)||
      finding?.ruleId!=='nuke.actor-burst'||finding.kind!=='nuke'||finding.actorId!==event.actorId||
      !Array.isArray(evidence)||evidence.length>5000||!Number.isSafeInteger(evaluatedAt)||evaluatedAt<0)return null;
  const lineage=successorLineage(incident,event.actorId);
  if(!lineage)return null;
  let policy,fresh;
  try {
    policy=validatePolicy(config.policy);
    fresh=evaluateDefense(evidence,event,policy,evaluatedAt)
      .find(item=>item.ruleId==='nuke.actor-burst'&&item.kind==='nuke'&&item.actorId===event.actorId);
  } catch {return null;}
  if(!fresh)return null;
  const createdAt=Number(incident.created_ms);
  if(!Number.isSafeInteger(createdAt)||createdAt<1)return null;

  const [[action]]=await db.execute(`SELECT id FROM defense_bot_actions
    WHERE guild_id=? AND incident_id=? LIMIT 1`,[event.guildId,incident.id]);
  // Even an unexpected status is a barrier. Absence is required, rather than
  // an assumption that a running/review/applied/planned row can be repeated.
  if(action)return null;

  if(!lineage.base) {
    // Successor metadata is only a pointer. Corroborate the original confirmed
    // ban, without changing or reissuing it, before accepting its attack window.
    const [[previous]]=await db.execute(`SELECT id,incident_id,guild_id,actor_id,status,created_ms,updated_ms
      FROM defense_bot_actions WHERE guild_id=? AND incident_id=? AND id=? LIMIT 1`,
      [event.guildId,lineage.previousIncidentId,lineage.previousActionId]);
    const priorCreated=count(previous?.created_ms),priorApplied=count(previous?.updated_ms);
    if(!previous||previous.id!==lineage.previousActionId||previous.incident_id!==lineage.previousIncidentId||
        previous.guild_id!==event.guildId||previous.actor_id!==event.actorId||previous.status!=='applied'||
        priorCreated===null||priorCreated<1||priorApplied===null||priorApplied<priorCreated||
        priorApplied!==lineage.previousAppliedAt||createdAt<=priorApplied||event.occurredAt<=priorApplied)return null;
    evidence=evidence.filter(item=>item&&item.occurredAt>priorApplied);
    fresh=evaluateDefense(evidence,event,policy,evaluatedAt)
      .find(item=>item.ruleId==='nuke.actor-burst'&&item.kind==='nuke'&&item.actorId===event.actorId);
    if(!fresh)return null;
  }

  // created_at provides the existing guild/time index range. Its seconds-only
  // precision is supplemented with the DB-written millisecond clock in JSON,
  // so the five-second budget cannot expire early within a clock second.
  const [[budget]]=await db.execute(`SELECT
      COALESCE(SUM(claim_ms>clock_ms-60000),0) AS guild_count,
      COALESCE(SUM(actor_id=? AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.incidentId'))=?
        AND claim_ms>clock_ms-60000),0) AS incident_count,
      COALESCE(SUM(actor_id=? AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.incidentId'))=?
        AND claim_ms>clock_ms-5000),0) AS incident_cooldown
    FROM (
      SELECT actor_id,details,COALESCE(CAST(JSON_UNQUOTE(JSON_EXTRACT(details,'$.claimedAtMs')) AS UNSIGNED),
        UNIX_TIMESTAMP(created_at)*1000) AS claim_ms
      FROM security_events WHERE guild_id=? AND event_type='attacker_ban_recheck_claimed'
        AND created_at>=NOW()-INTERVAL 61 SECOND
    ) AS claims CROSS JOIN (SELECT UNIX_TIMESTAMP(NOW(3))*1000 AS clock_ms) AS clock`,
    [event.actorId,incident.id,event.actorId,incident.id,event.guildId]);
  const guildCount=count(budget?.guild_count),incidentCount=count(budget?.incident_count),cooldown=count(budget?.incident_cooldown);
  if(guildCount===null||incidentCount===null||cooldown===null||cooldown>0||
      incidentCount>=BAN_RECHECK_LIMITS.incidentPerMinute||guildCount>=BAN_RECHECK_LIMITS.guildPerMinute)return null;

  const eventIds=actorEvidenceIds(evidence,event,policy,evaluatedAt);
  const details={incidentId:incident.id,triggerEventId:event.id,score:fresh.score,reasons:fresh.reasons,eventIds};
  const [claim]=await db.execute(`INSERT INTO security_events (guild_id,actor_id,event_type,details,created_at)
    VALUES (?,?,'attacker_ban_recheck_claimed',
      JSON_SET(?,'$.claimedAtMs',CAST(UNIX_TIMESTAMP(NOW(3))*1000 AS UNSIGNED)),NOW(3))`,
    [event.guildId,event.actorId,JSON.stringify(details)]);
  if(claim?.affectedRows!==1)throw new Error('Ban preflight recheck claim could not be confirmed');
  return {id:incident.id,guildId:event.guildId,...fresh,mode:'enforce',createdAt,
    eventIds,responseRecheck:true,triggerEventId:event.id,
    ...(!lineage.base?{previousIncidentId:lineage.previousIncidentId,previousActionId:lineage.previousActionId,
      previousAppliedAt:lineage.previousAppliedAt}:{}),
    recheck:{cooldownMs:BAN_RECHECK_LIMITS.cooldownMs,incidentPerMinute:BAN_RECHECK_LIMITS.incidentPerMinute,
      guildPerMinute:BAN_RECHECK_LIMITS.guildPerMinute}};
}
