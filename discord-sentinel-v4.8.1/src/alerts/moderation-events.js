import {AuditLogEvent} from 'discord.js';
import {sendSecurityAlert as defaultAlert} from './dispatcher.js';
import {log as defaultLog,sanitizeText} from '../logger.js';

const ID=/^[1-9]\d{15,21}$/;
const DISCORD_EPOCH=1420070400000n;
const FUTURE_SKEW_MS=5000;
export const MODERATION_LOG_LIMITS=Object.freeze({maxEntries:10_000,retentionMs:120_000});

function validId(value) {
  return typeof value==='string'&&ID.test(value)&&BigInt(value)<=(1n<<64n)-1n;
}
function actionFor(entry) {
  if(entry.action===AuditLogEvent.MemberBanAdd)return {event:'ban',label:'Member banned',categories:['ban','moderation']};
  if(entry.action===AuditLogEvent.MemberBanRemove)return {event:'unban',label:'Member unbanned',categories:['unban','moderation']};
  if(entry.action===AuditLogEvent.MemberKick)return {event:'kick',label:'Member kicked',categories:['moderation']};
  if(entry.action!==AuditLogEvent.MemberUpdate||!Array.isArray(entry.changes))return null;
  const changes=entry.changes.filter(change=>change?.key==='communication_disabled_until');
  if(changes.length!==1)return null;
  const change=changes[0],before=change.old??null,after=change.new??null;
  if(before===after)return null;
  const time=value=>typeof value==='string'&&value.length<=64&&Number.isSafeInteger(Date.parse(value));
  if(before!==null&&!time(before)||after!==null&&!time(after))return null;
  return after===null?{event:'timeout_removed',label:'Member timeout removed',categories:['moderation']}:
    {event:'timeout_set',label:'Member timeout updated',categories:['moderation']};
}
function normalize(entry,guild,at,retentionMs) {
  if(!entry||!validId(guild?.id)||!validId(entry.id)||!Number.isSafeInteger(at)||at<1)return null;
  const occurredAt=entry.createdTimestamp;
  if(!Number.isSafeInteger(occurredAt)||occurredAt!==Number((BigInt(entry.id)>>22n)+DISCORD_EPOCH)||
      occurredAt<=at-retentionMs||occurredAt>at+FUTURE_SKEW_MS)return null;
  if(entry.guildId!==undefined&&entry.guildId!==guild.id||entry.guild!==undefined&&entry.guild?.id!==guild.id)return null;
  const actorId=entry.executorId??entry.executor?.id??null,targetId=entry.targetId??entry.target?.id;
  if(actorId!==null&&!validId(actorId)||!validId(targetId))return null;
  if(entry.executor?.id!==undefined&&entry.executor.id!==actorId||entry.target?.id!==undefined&&entry.target.id!==targetId||
      entry.target?.guildId!==undefined&&entry.target.guildId!==guild.id||
      entry.target?.guild!==undefined&&entry.target.guild?.id!==guild.id)return null;
  const action=actionFor(entry);if(!action)return null;
  return {...action,auditId:entry.id,guildId:guild.id,actorId,targetId,occurredAt};
}

/** Observe confirmed moderation actions without guessing an executor or treating
 * ordinary administrative activity as an attack. Existing join batching and
 * actual detection/quarantine producers retain their own category routing. */
export function createModerationEventLogs(services={}) {
  const alert=services.sendSecurityAlert||defaultAlert,log=services.log||defaultLog,now=services.now||Date.now;
  const maxEntries=services.maxEntries??MODERATION_LOG_LIMITS.maxEntries,
    retentionMs=services.retentionMs??MODERATION_LOG_LIMITS.retentionMs;
  if(!Number.isSafeInteger(maxEntries)||maxEntries<1||maxEntries>100_000||
      !Number.isSafeInteger(retentionMs)||retentionMs<1||retentionMs>86400_000)
    throw new RangeError('Invalid moderation log bounds');
  const entries=new Map();let stopped=false,lastPrune=-Infinity,nextCapacityNotice=0;
  function report(event,details) {
    try {log('warn',event,details);}catch { /* Notifications cannot interrupt enforcement. */ }
  }
  function prune(at=now()) {
    for(const [key,until] of entries)if(until<=at)entries.delete(key);
    lastPrune=at;
  }
  async function onAuditEntry(entry,guild) {
    if(stopped)return {action:'stopped'};
    const at=now(),event=normalize(entry,guild,at,retentionMs);
    if(!event)return {action:'ignored'};
    if(at-lastPrune>=1000||entries.size>=maxEntries)prune(at);
    const key=`${event.guildId}:${event.auditId}`;
    if(entries.has(key))return {action:'duplicate'};
    if(entries.size>=maxEntries) {
      if(at>=nextCapacityNotice) {
        nextCapacityNotice=at+60_000;report('moderation_log_capacity',{guildId:event.guildId});
      }
      return {action:'capacity'};
    }
    // Reserve synchronously before dispatching either category. Concurrent
    // deliveries and copied audit reasons cannot inflate the notification flow.
    entries.set(key,Math.max(at,event.occurredAt)+retentionMs);
    const content=`**Spectrum Security moderation · ${event.label}**\n`+
      `Target ID: ${event.targetId}\nExecutor ID: ${event.actorId??'unavailable; no executor inferred'}\n`+
      `Audit ID: ${event.auditId}\nOccurred: <t:${Math.floor(event.occurredAt/1000)}:F>`;
    const outcomes=await Promise.allSettled(event.categories.map(category=>
      Promise.resolve().then(()=>alert(guild,category,content))));
    let queued=0,dropped=0,failed=0;
    for(let index=0;index<outcomes.length;index++) {
      const outcome=outcomes[index];
      if(outcome.status==='fulfilled'&&outcome.value?.queued===true)queued++;
      else if(outcome.status==='fulfilled'&&outcome.value?.dropped===true)dropped++;
      else {
        failed++;report('moderation_log_failed',{guildId:event.guildId,auditId:event.auditId,category:event.categories[index],
          error:sanitizeText(outcome.status==='rejected'?String(outcome.reason?.message||outcome.reason):'Alert enqueue was not confirmed').slice(0,200)});
      }
    }
    return {action:queued===outcomes.length?'queued':queued?'partial':failed?'failed':'dropped',
      event:event.event,auditId:event.auditId,attempted:outcomes.length,queued,dropped,failed};
  }
  function stop(){stopped=true;entries.clear();}
  return {onAuditEntry,prune,stop,stateSizes:()=>({entries:entries.size,stopped})};
}

const logs=createModerationEventLogs();
export const onModerationAuditEntry=logs.onAuditEntry;
export const pruneModerationLogs=logs.prune;
export const stopModerationLogs=logs.stop;
