import {AuditLogEvent} from 'discord.js';
import {getRestorePlan as authenticatedRestorePlan} from '../recovery/store.js';
import {ALERT_CATEGORIES} from '../alerts/routing.js';

const ID=/^[1-9]\d{15,21}$/;
const UUID='[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const RECOVERY=new RegExp(`^(?:Sentinel|Spectrum Security) recovery (${UUID}) (${UUID})$`,'i');
const QUARANTINE=new RegExp(`^(?:Sentinel|Spectrum Security) quarantine setup (${UUID})$`,'i');
const LOG_PLAN=new RegExp(`^(?:Sentinel|Spectrum Security) log setup (${UUID}) (__parent|[a-z]+)$`,'i');
const LOG_CATEGORIES=new Set(ALERT_CATEGORIES.filter(category=>category!=='all'));
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;
const close=(value,at)=>Number.isSafeInteger(Number(value))&&Number(value)>0&&Math.abs(Number(value)-at)<=30_000;
const plain=value=>value&&typeof value==='object'&&!Array.isArray(value);

function bound(event,entry,guild) {
  const botId=guild?.client?.user?.id;
  if(event?.kind!=='channel_create'||event.details?.selfExecutor!==true||event.details.source!=='audit'||
      entry?.action!==AuditLogEvent.ChannelCreate||event.details.auditAction!==entry.action||
      !ID.test(guild?.id||'')||event.guildId!==guild.id||!ID.test(botId||'')||event.actorId!==botId||
      !ID.test(event.targetId||'')||!ID.test(entry.id||'')||event.id!==`audit:${entry.id}`||
      !Number.isSafeInteger(entry.createdTimestamp)||entry.createdTimestamp<1||event.occurredAt!==entry.createdTimestamp||
      typeof entry.reason!=='string')return false;
  const executor=entry.executorId??entry.executor?.id,target=entry.targetId??entry.target?.id;
  if(executor!==botId||target!==event.targetId)return false;
  if(entry.executorId!=null&&entry.executor?.id!=null&&entry.executorId!==entry.executor.id)return false;
  if(entry.targetId!=null&&entry.target?.id!=null&&entry.targetId!==entry.target.id)return false;
  return entry.guildId===undefined||entry.guildId===guild.id;
}

async function journals(db,event,type,actorId) {
  const at=event.occurredAt;
  const [rows]=await db.execute(`SELECT guild_id,actor_id,event_type,details,UNIX_TIMESTAMP(created_at)*1000 AS created_ms
    FROM security_events WHERE guild_id=? AND actor_id=? AND event_type=?
      AND created_at BETWEEN FROM_UNIXTIME(?) AND FROM_UNIXTIME(?) ORDER BY id DESC LIMIT 10`,
    [event.guildId,actorId,type,(at-30_000)/1000,(at+30_000)/1000]);
  return rows.filter(row=>row.guild_id===event.guildId&&row.actor_id===actorId&&row.event_type===type&&close(row.created_ms,at))
    .map(row=>parse(row.details)).filter(plain);
}

async function recovery(event,match,db,{recoveryKeys,getRestorePlan=authenticatedRestorePlan}) {
  if(!recoveryKeys)return false;
  let record;
  try {record=await getRestorePlan(db,event.guildId,match[1],recoveryKeys);}
  catch(error) {if(error?.message==='Restore plan not found in this server')return false;throw error;}
  if(!record||record.id!==match[1]||record.guildId!==event.guildId||record.plan?.version!==1||record.plan.guildId!==event.guildId||
      !['running','review','completed'].includes(record.status)||!Array.isArray(record.plan.actions)||!Array.isArray(record.actions)||
      !Array.isArray(record.mappings)||!Array.isArray(record.plan.mappings))return false;
  const approved=record.plan.actions.filter(row=>row.id===match[2]);
  const outcomes=record.actions.filter(row=>row.id===match[2]);
  if(approved.length!==1||outcomes.length!==1)return false;
  const action=approved[0],row=outcomes[0];
  if(action.kind!=='channel_create'||action.objectType!=='channel'||action.status!=='planned'||action.before!==null||
      !ID.test(action.oldId||'')||action.oldId===event.targetId||row.kind!==action.kind||row.oldId!==action.oldId||
      row.status!=='applied'||row.targetId!==event.targetId||!close(row.updatedAt,event.occurredAt))return false;
  const initial=record.plan.mappings.filter(mapping=>mapping.kind==='channel'&&mapping.oldId===action.oldId);
  const mapped=record.mappings.filter(mapping=>mapping.kind==='channel'&&mapping.oldId===action.oldId);
  return initial.length===1&&initial[0].status==='unresolved'&&initial[0].newId===null&&mapped.length===1&&
    mapped[0].status==='created'&&mapped[0].newId===event.targetId;
}

/** Suppress only a specific own-bot channel create corroborated by an owner
 * setup journal or authenticated applied recovery receipt. A reason prefix,
 * channel name, bot identity or managed-channel row alone is never authority.
 * Caller holds the shared guild lock; database/authentication errors propagate
 * so the caller can retain the original event as ordinary detection evidence. */
export async function isExpectedChannelCreate(event,entry,guild,db,services={}) {
  if(!bound(event,entry,guild))return false;
  const recovered=RECOVERY.exec(entry.reason);
  if(recovered)return recovery(event,recovered,db,services);
  const ownerId=guild.ownerId;
  if(!ID.test(ownerId||''))return false;
  const plannedLog=LOG_PLAN.exec(entry.reason);
  if(plannedLog) {
    if(plannedLog[2]!=='__parent'&&!LOG_CATEGORIES.has(plannedLog[2]))return false;
    const [[row]]=await db.execute(`SELECT id,guild_id,category,owner_id,status,channel_id,created_ms,updated_ms
      FROM guild_log_channel_plans WHERE guild_id=? AND id=? AND category=? LIMIT 1`,
      [event.guildId,plannedLog[1],plannedLog[2]]);
    return Boolean(row&&row.id===plannedLog[1]&&row.guild_id===event.guildId&&row.category===plannedLog[2]&&
      row.owner_id===ownerId&&row.status==='applied'&&row.channel_id===event.targetId&&
      close(row.updated_ms,event.occurredAt)&&Number.isSafeInteger(Number(row.created_ms))&&
      Number(row.created_ms)>0&&Number(row.created_ms)<=event.occurredAt+30_000);
  }
  const gate=/^(?:Sentinel|Spectrum Security) security setup by ([1-9]\d{15,21})$/.exec(entry.reason);
  if(gate) {
    if(gate[1]!==ownerId)return false;
    return (await journals(db,event,'gate_initialized',gate[1])).some(details=>details.channelId===event.targetId);
  }
  const parent=/^(?:Sentinel|Spectrum Security) private log-channel setup requested by ([1-9]\d{15,21})$/.exec(entry.reason);
  const log=/^(?:Sentinel|Spectrum Security) ([a-z]+) audit log channel requested by ([1-9]\d{15,21})$/.exec(entry.reason);
  if(parent||log) {
    const actor=parent?parent[1]:log[2];
    if(actor!==ownerId||log&&!LOG_CATEGORIES.has(log[1]))return false;
    const [rows]=parent?await db.execute(`SELECT guild_id,category,channel_id,parent_id FROM guild_log_channels
      WHERE guild_id=? AND parent_id=? ORDER BY category LIMIT 5`,[event.guildId,event.targetId]):
      await db.execute(`SELECT guild_id,category,channel_id,parent_id FROM guild_log_channels
      WHERE guild_id=? AND category=? AND channel_id=? LIMIT 1`,[event.guildId,log[1],event.targetId]);
    if(!rows.some(row=>row.guild_id===event.guildId&&LOG_CATEGORIES.has(row.category)&&
        (parent?row.parent_id===event.targetId:row.category===log[1]&&row.channel_id===event.targetId)))return false;
    return (await journals(db,event,'auto_logs_setup',actor)).length>0;
  }
  const quarantine=QUARANTINE.exec(entry.reason);
  if(quarantine) return (await journals(db,event,'quarantine_setup_progress',ownerId))
    .some(details=>details.setupId===quarantine[1]&&details.phase==='info_created'&&details.channelId===event.targetId);
  return false;
}
