import {evaluateDefense,validatePolicy,maxWindowMs} from './core/defense-policy.js';

const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ID=/^[1-9]\d{15,21}$/;
const timestamp=value=>{
  if(typeof value!=='number'&&(typeof value!=='string'||!/^\d+$/.test(value)))return null;
  const parsed=Number(value);
  return Number.isSafeInteger(parsed)&&parsed>0?parsed:null;
};

function ownActorScope(scope,actorId) {
  const base=`nuke.actor-burst:${actorId}`;
  return scope===base||(typeof scope==='string'&&scope.startsWith(`${base}:after:`)&&UUID.test(scope.slice(base.length+7)));
}

/** Caller holds the shared guild lock and recordSignal transaction, and has
 * inserted a NEW deduplicated event. This only prepares a successor incident;
 * the caller must enforce the open-incident budget, check its deterministic
 * scope, and persist it before any Discord request. A previous ban remains
 * immutable and only a confirmed applied ban can begin another attack window.
 */
export async function claimRepeatAttack(db,{event,finding,incident,config,evidence,evaluatedAt}={}) {
  if(!event||typeof event.guildId!=='string'||!ID.test(event.guildId)||
      typeof event.actorId!=='string'||!ID.test(event.actorId)||
      !incident||typeof incident.id!=='string'||!UUID.test(incident.id)||
      incident.guild_id!==event.guildId||incident.actor_id!==event.actorId||
      incident.rule_id!=='nuke.actor-burst'||!ownActorScope(incident.scope_key,event.actorId)||
      incident.mode!=='enforce'||!['open','resolved'].includes(incident.status)||timestamp(incident.created_ms)===null||
      config?.policy?.mode!=='enforce'||finding?.ruleId!=='nuke.actor-burst'||finding.kind!=='nuke'||
      finding.actorId!==event.actorId||!Array.isArray(evidence)||evidence.length>5000||
      !Number.isSafeInteger(evaluatedAt)||evaluatedAt<0)return null;

  let policy;
  try {
    policy=validatePolicy(config.policy);
    if(!evaluateDefense(evidence,event,policy,evaluatedAt).some(item=>
      item.ruleId==='nuke.actor-burst'&&item.kind==='nuke'&&item.actorId===event.actorId))return null;
  } catch {return null;}

  const [[action]]=await db.execute(`SELECT id,incident_id,guild_id,actor_id,status,created_ms,updated_ms
    FROM defense_bot_actions WHERE guild_id=? AND incident_id=? LIMIT 1`,[event.guildId,incident.id]);
  // Planned, running, review and unknown outcomes must never be treated as a
  // successful prior ban, or as authorization to repeat an ambiguous request.
  if(!action||action.status!=='applied'||typeof action.id!=='string'||!UUID.test(action.id)||
      action.incident_id!==incident.id||action.guild_id!==event.guildId||action.actor_id!==event.actorId)return null;
  const createdAt=timestamp(action.created_ms),appliedAt=timestamp(action.updated_ms);
  if(createdAt===null||appliedAt===null||appliedAt<createdAt||appliedAt>evaluatedAt||
      event.occurredAt<=appliedAt)return null;

  const freshEvidence=[],seen=new Set(),earliest=evaluatedAt-maxWindowMs(policy);
  for(const item of [event,...evidence]) {
    if(!item||item.guildId!==event.guildId||item.actorId!==event.actorId||item.kind==='member_join'||
        !Number.isSafeInteger(item.occurredAt)||item.occurredAt<=appliedAt||
        item.occurredAt<earliest||item.occurredAt>evaluatedAt||seen.has(item.id))continue;
    // Reuse the engine's normalized-event validation, including supported
    // action kinds. The trigger wins if a replay supplies a conflicting ID.
    try {evaluateDefense([],item,policy,evaluatedAt);}catch {continue;}
    seen.add(item.id);freshEvidence.push(item);
  }
  const fresh=evaluateDefense(freshEvidence,event,policy,evaluatedAt).find(item=>
    item.ruleId==='nuke.actor-burst'&&item.kind==='nuke'&&item.actorId===event.actorId);
  if(!fresh)return null;

  return {scope:`nuke.actor-burst:${event.actorId}:after:${action.id}`,
    finding:fresh,evidence:freshEvidence,eventIds:freshEvidence.slice(0,100).map(item=>item.id),
    previousIncidentId:incident.id,previousActionId:action.id,previousAppliedAt:appliedAt};
}
