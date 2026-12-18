import { randomUUID } from 'node:crypto';
import { getPool } from './db.js';
import { DEFAULT_POLICY, validatePolicy, evaluateDefense, maxWindowMs } from './core/defense-policy.js';
import {claimBanRecheck} from './defense-recheck.js';
import {claimRepeatAttack} from './defense-repeat.js';

export const jsonValue = value => typeof value === 'string' ? JSON.parse(value) : value;
export async function ensureDefense(guildId, db = getPool()) {
  await db.execute('INSERT IGNORE INTO defense_guilds (guild_id,policy,updated_ms) VALUES (?,?,?)',
    [guildId, JSON.stringify(DEFAULT_POLICY), Date.now()]);
}
export async function defenseConfig(guildId, db = getPool()) {
  const [[row]] = await db.execute('SELECT * FROM defense_guilds WHERE guild_id=?', [guildId]);
  return row ? { ...row, policy: validatePolicy(jsonValue(row.policy)), hold: Boolean(row.hold) } : null;
}
export async function verificationHold(guildId, db = getPool()) {
  const [[row]] = await db.execute(`SELECT (
    EXISTS(SELECT 1 FROM defense_guilds WHERE guild_id=? AND hold=1) OR
    EXISTS(SELECT 1 FROM raid_states WHERE guild_id=? AND status IN ('planned','active','degraded') AND expires_ms>?) OR
    EXISTS(SELECT 1 FROM recovery_restore_plans WHERE guild_id=? AND status IN ('running','review'))
  ) AS held`, [guildId,guildId,Date.now(),guildId]);
  return Boolean(Number(row?.held));
}
export async function savePolicy(guildId, policy, db) {
  const validated = validatePolicy(policy);
  await db.execute('UPDATE defense_guilds SET policy=?,updated_ms=? WHERE guild_id=?',
    [JSON.stringify(validated), Date.now(), guildId]);
  return validated;
}

// Caller holds guild named lock. Commit evidence, incident and verification hold
// together before attempting any Discord mutation.
export async function recordSignal(event, db) {
  await db.beginTransaction();
  try {
    let config = await defenseConfig(event.guildId, db);
    if (!config) {
      // Gateway activity can beat startup/guild-join initialization. Keep that
      // evidence under the safe default observe policy instead of dropping it.
      await ensureDefense(event.guildId,db);
      config=await defenseConfig(event.guildId,db);
      if(!config)throw new Error('Defense initialization could not be confirmed');
    }
    const now = Date.now();
    if (!Number.isFinite(event.occurredAt) || event.occurredAt < now - 120_000 || event.occurredAt > now + 30_000) {
      await db.commit(); return [];
    }
    const [insert] = await db.execute(`INSERT IGNORE INTO defense_events
      (guild_id,event_id,actor_id,kind,occurred_ms,payload) VALUES (?,?,?,?,?,?)`,
      [event.guildId, event.id, event.actorId, event.kind, event.occurredAt, JSON.stringify(event)]);
    if (!insert.affectedRows) { await db.commit(); return []; }
    // Bound evidence. At overflow the window is saturated, never an unbounded memory read.
    const [rows] = await db.execute(`SELECT payload FROM defense_events
      WHERE guild_id=? AND occurred_ms>=? AND occurred_ms<=? ORDER BY occurred_ms DESC LIMIT 5000`,
      [event.guildId, now - maxWindowMs(config.policy), now]);
    const evidence = rows.map(row => jsonValue(row.payload));
    let findings = evaluateDefense(evidence, event, config.policy,now);
    let actorEvidence=evidence,lastActorBan=null;
    if(findings.some(finding=>finding.ruleId==='nuke.actor-burst')) {
      // A confirmed earlier ban is an evidence boundary even after its incident
      // was resolved. No later attack can borrow the previous attack's score.
      const [[lastBan]]=await db.execute(`SELECT id,incident_id,guild_id,actor_id,status,created_ms,updated_ms FROM defense_bot_actions
        WHERE guild_id=? AND actor_id=? AND status='applied' ORDER BY updated_ms DESC LIMIT 1`,
        [event.guildId,event.actorId]);
      if(lastBan) {
        lastActorBan=lastBan;
        const boundary=Number(lastBan.updated_ms);
        if(!Number.isSafeInteger(boundary)||boundary<1)throw new Error('Invalid confirmed ban evidence boundary');
        actorEvidence=evidence.filter(item=>item.actorId===event.actorId&&item.occurredAt>boundary);
        // The rule prepends its current trigger to supplied evidence. Reject a
        // late pre-ban trigger explicitly rather than letting it re-enter the
        // post-ban evidence set after the old incident was resolved.
        const fresh=event.occurredAt>boundary?evaluateDefense(actorEvidence,event,config.policy,now)
          .find(finding=>finding.ruleId==='nuke.actor-burst'):null;
        findings=findings.flatMap(finding=>finding.ruleId==='nuke.actor-burst'?(fresh?[fresh]:[]):[finding]);
      }
    }
    const incidents = [];
    for (let finding of findings) {
      let scope = `${finding.ruleId}:${finding.actorId || 'guild'}`;
      let incidentEvidence=finding.actorId?actorEvidence:evidence,repeat=null;
      const actorFinding=finding.ruleId==='nuke.actor-burst'&&finding.actorId;
      let [[existing]] = await db.execute(`SELECT id,guild_id,actor_id,rule_id,scope_key,mode,status,created_ms,evidence FROM defense_incidents
        WHERE guild_id=? AND ${actorFinding?'rule_id=? AND actor_id=?':'scope_key=?'} AND mode=? AND ${actorFinding?"status IN ('open','resolved')":"status='open'"}
        ORDER BY created_ms DESC,id DESC LIMIT 1`,
        [event.guildId,...(actorFinding?[finding.ruleId,finding.actorId]:[scope]),config.policy.mode]);
      // A reviewed successor still defines the latest confirmed attack boundary.
      // Do not fall back to an older open predecessor and rediscover its already
      // existing successor. Resolved incidents without that ban are ordinary
      // owner-reviewed history, rather than candidates for automatic retries.
      if(existing?.status==='resolved'&&lastActorBan?.incident_id!==existing.id)existing=null;
      if (existing) {
        repeat=await claimRepeatAttack(db,{event,finding,incident:existing,config,evidence:incidentEvidence,evaluatedAt:now});
        if(!repeat) {
          const recheck=await claimBanRecheck(db,{event,finding,incident:existing,config,evidence:incidentEvidence,evaluatedAt:now});
          if(recheck)incidents.push(recheck);
          continue;
        }
        scope=repeat.scope;finding=repeat.finding;incidentEvidence=repeat.evidence;
        const [[successor]]=await db.execute('SELECT id FROM defense_incidents WHERE guild_id=? AND scope_key=? LIMIT 1',
          [event.guildId,scope]);
        if(successor)continue;
      }
      // Bound normal open incidents per mode. Enforcement saturation receives
      // one durable guild incident and holds grants instead of silently stopping.
      const [[count]] = await db.execute(`SELECT COUNT(*) AS total FROM defense_incidents
        WHERE guild_id=? AND mode=? AND status='open'`, [event.guildId,config.policy.mode]);
      if (Number(count.total) >= 20) {
        if (config.policy.mode!=='enforce') continue;
        finding={ruleId:'system.incident-budget',kind:'nuke',actorId:null,score:Number(count.total),
          reasons:['Open incident budget reached. Verification is held; further actor containment requires owner review.']};
        scope='system.incident-budget:guild';
        const [[budget]]=await db.execute(`SELECT id FROM defense_incidents
          WHERE guild_id=? AND scope_key=? AND status='open' LIMIT 1`,[event.guildId,scope]);
        if (budget) continue;
        repeat=null;incidentEvidence=evidence;
      }
      const createdAt=repeat?Math.max(now,Number(existing.created_ms)+1,repeat.previousAppliedAt+1):now;
      const incident = { id: randomUUID(), guildId: event.guildId, ...finding, mode: config.policy.mode,
        eventIds: incidentEvidence.map(e => e.id).slice(0, 100), createdAt,
        ...(repeat?{previousIncidentId:repeat.previousIncidentId,previousActionId:repeat.previousActionId,
          previousAppliedAt:repeat.previousAppliedAt}:{}) };
      await db.execute(`INSERT INTO defense_incidents
        (id,guild_id,rule_id,actor_id,scope_key,mode,evidence,created_ms) VALUES (?,?,?,?,?,?,?,?)`,
        [incident.id, event.guildId, finding.ruleId, finding.actorId, scope, config.policy.mode,
          JSON.stringify(incident), createdAt]);
      if (config.policy.mode === 'enforce') {
        await db.execute('UPDATE defense_guilds SET hold=1,updated_ms=? WHERE guild_id=?', [now,event.guildId]);
      }
      incidents.push(incident);
    }
    await db.commit();
    return incidents;
  } catch (error) { await db.rollback(); throw error; }
}
export async function recentIncidents(guildId, db = getPool()) {
  const [rows] = await db.execute(`SELECT * FROM defense_incidents WHERE guild_id=? ORDER BY (status='open') DESC,created_ms DESC LIMIT 10`, [guildId]);
  return rows.map(row => ({ ...row, evidence: jsonValue(row.evidence) }));
}
export async function incidentActions(guildId, incidentId, db) {
  const [rows] = await db.execute(`SELECT * FROM defense_actions WHERE guild_id=? AND incident_id=? ORDER BY created_ms,id`,
    [guildId,incidentId]);
  return rows.map(row => ({ ...row, snapshot: jsonValue(row.snapshot) }));
}
export async function planRoleActions(incident, roles, db) {
  // A bounded removal plan is persisted in one transaction before the first call.
  if (roles.length > 25) throw new Error('Too many privileged roles; manual containment required');
  await db.beginTransaction();
  try {
    for (const role of roles) {
      const now = Date.now();
      await db.execute(`INSERT IGNORE INTO defense_actions
        (id,incident_id,guild_id,actor_id,role_id,snapshot,created_ms,updated_ms) VALUES (?,?,?,?,?,?,?,?)`,
        [randomUUID(),incident.id,incident.guildId,incident.actorId,role.id,JSON.stringify(role),now,now]);
    }
    await db.commit();
  } catch (error) { await db.rollback(); throw error; }
  return incidentActions(incident.guildId, incident.id, db);
}
export async function actionState(id, status, db, error = null) {
  await db.execute('UPDATE defense_actions SET status=?,last_error=?,updated_ms=? WHERE id=?',
    [status, error ? String(error).slice(0,200) : null,Date.now(),id]);
}
export async function resolveIncident(guildId, incidentId, db) {
  const [result] = await db.execute(`UPDATE defense_incidents SET status='resolved',resolved_ms=?
    WHERE guild_id=? AND id=? AND status='open'`, [Date.now(),guildId,incidentId]);
  return result.affectedRows === 1;
}
export async function releaseHold(guildId, db) {
  const [[restoring]]=await db.execute(`SELECT COUNT(*) AS total FROM recovery_restore_plans WHERE guild_id=? AND status IN ('running','review')`,[guildId]);
  if(Number(restoring.total)) throw new Error('Complete or explicitly cancel recovery plans before releasing verification');
  const [[row]] = await db.execute(`SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=? AND status='open' AND mode='enforce'`, [guildId]);
  if (Number(row.total)) throw new Error('Resolve open enforcement incidents before releasing the verification hold');
  await db.execute('UPDATE defense_guilds SET hold=0,updated_ms=? WHERE guild_id=?', [Date.now(),guildId]);
}
export async function cleanupDefense() {
  // Retain dedupe events 7 days, resolved evidence 90 days; never delete open incidents/actions.
  const db = getPool();
  await db.execute('DELETE FROM defense_events WHERE occurred_ms<? LIMIT 10000', [Date.now()-7*86400_000]);
  await db.execute(`DELETE a FROM defense_actions a JOIN defense_incidents i ON a.incident_id=i.id
    WHERE i.status='resolved' AND i.resolved_ms<? AND a.status IN ('restored','skipped')`, [Date.now()-90*86400_000]);
  await db.execute(`DELETE a FROM defense_bot_actions a JOIN defense_incidents i ON a.incident_id=i.id AND a.guild_id=i.guild_id
    WHERE i.status='resolved' AND a.status='applied' AND a.updated_ms<?`,[Date.now()-90*86400_000]);
}
