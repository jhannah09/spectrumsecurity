import {AuditLogEvent,PermissionFlagsBits} from 'discord.js';
import {auditEvent as defaultAuditEvent} from '../db.js';
import {sendSecurityAlert as defaultAlert} from '../alerts/dispatcher.js';
import {log as defaultLog,sanitizeText} from '../logger.js';
import {handleAuditEntry as defaultHandleAuditEntry} from './defense.js';

const ID=/^[1-9]\d{15,21}$/;
const RETRY_DELAYS=[750,1250];
const RETENTION_MS=120_000,CORRELATION_MS=15_000,FUTURE_MS=5000;
export const DELETION_AUDIT_LIMITS=Object.freeze({maxActive:4,maxPending:200,maxGuildPending:40,
  maxDeletedIds:10_000,maxNotices:1000,auditLimit:25,maxAttempts:3});

/** Deleted-object Gateway events identify the object, never its executor.
 * Fetch only the corresponding audit action and corroborate the exact target.
 * Feed the original audit ID into the existing durable defense-event dedupe so
 * a later GuildAuditLogEntryCreate delivery cannot count the deletion twice.
 */
export function createDeletionAuditMonitor(services={}) {
  const now=services.now||Date.now,schedule=services.setTimeout||setTimeout,
    cancel=services.clearTimeout||clearTimeout,log=services.log||defaultLog,
    audit=services.auditEvent||defaultAuditEvent,alert=services.sendSecurityAlert||defaultAlert,
    handle=services.handleAuditEntry||defaultHandleAuditEntry;
  const limits={...DELETION_AUDIT_LIMITS};
  for(const key of ['maxActive','maxPending','maxGuildPending','maxDeletedIds','maxNotices']) {
    if(services[key]!==undefined)limits[key]=services[key];
    if(!Number.isSafeInteger(limits[key])||limits[key]<1)throw new RangeError(`Invalid deletion audit ${key}`);
  }
  const guilds=new Map(),deleted=new Map(),jobs=new Set(),notices=new Map();
  let active=0,pending=0,reporting=0,stopped=false,lastPruned=-Infinity;

  function prune(at=now()) {
    for(const [key,row] of deleted)if(!row.pending&&row.until<=at)deleted.delete(key);
    for(const [key,until] of notices)if(until<=at)notices.delete(key);
    lastPruned=at;
  }
  async function report(job,code,error=null) {
    const at=now(),key=`${job.guildId}:${code}`;
    if((notices.get(key)||0)>at)return;
    prune(at);
    // Warning delivery is bounded too: a capacity flood must not create an
    // unbounded number of database requests or alert promises of its own.
    if(notices.size>=limits.maxNotices||reporting>=limits.maxActive)return;
    notices.set(key,at+60_000);reporting++;
    const message=error?sanitizeText(error?.message||String(error)).slice(0,300):null;
    const details={targetId:job.targetId,kind:job.kind,code,attempts:job.attempts||0,
      receivedAt:job.receivedAt,...(message?{error:message}:{})};
    log('warn','deletion_audit_degraded',{guildId:job.guildId,...details});
    try {
      const results=await Promise.allSettled([
        Promise.resolve().then(()=>audit(job.guildId,null,'deletion_audit_degraded',details)),
        Promise.resolve().then(()=>alert(job.guild,'antinuke',
          `**Spectrum Security deletion detection degraded**\nA ${job.kind==='channel_delete'?'channel':job.kind==='role_delete'?'role':job.kind} audit event `+
          `(${job.targetId}) could not be safely attributed (${code}). Check Spectrum Security's View Audit Log permission `+
          'and the server audit log. Spectrum Security will not infer an executor from another entry.',
          {throttleKey:'deletion-audit-degraded',throttleMs:60_000}))
      ]);
      for(let index=0;index<results.length;index++)if(results[index].status==='rejected')
        log('warn','deletion_audit_warning_failed',{guildId:job.guildId,
          destination:index===0?'journal':'alert',error:sanitizeText(results[index].reason?.message||results[index].reason).slice(0,300)});
    } finally {reporting--;}
  }
  function finish(job,result) {
    if(job.done)return;
    job.done=true;pending--;job.state.total--;jobs.delete(job);job.group.jobs.delete(job);
    const remembered=deleted.get(job.key);
    if(remembered){remembered.pending=false;remembered.until=now()+RETENTION_MS;}
    if(!job.state.total&&!job.state.running)guilds.delete(job.guildId);
    job.resolve(result);
  }
  function corroborates(entry,job,at) {
    const webhook=[AuditLogEvent.WebhookCreate,AuditLogEvent.WebhookUpdate,AuditLogEvent.WebhookDelete].includes(job.action);
    const channel=entry?.target?.channelId??entry?.changes?.find?.(c=>c.key==='channel_id')?.new??entry?.changes?.find?.(c=>c.key==='channel_id')?.old;
    if(webhook && (channel!==job.targetId||!ID.test(entry?.targetId||'')))return false;
    if(!entry||!ID.test(entry.id||'')||entry.action!==job.action||(!webhook&&entry.targetId!==job.targetId)||
        !Number.isSafeInteger(entry.createdTimestamp)||entry.createdTimestamp<job.receivedAt-CORRELATION_MS||
        entry.createdTimestamp>job.receivedAt+FUTURE_MS||entry.createdTimestamp<at-RETENTION_MS||
        entry.createdTimestamp>at+FUTURE_MS)return false;
    // SDK audit entries do not carry their own guild field. Their provenance is
    // the exact guild.fetchAuditLogs call; reject conflicting metadata if any.
    if((entry.guildId!==undefined&&entry.guildId!==job.guildId)||
        (entry.guild!==undefined&&entry.guild?.id!==job.guildId)||
        (entry.target?.guildId!==undefined&&entry.target.guildId!==job.guildId)||
        (entry.target?.guild!==undefined&&entry.target.guild?.id!==job.guildId)||
        (entry.target?.id!==undefined&&entry.target.id!==entry.targetId))return false;
    return true;
  }
  async function degradeGroup(group,code,error=null) {
    for(const job of group.jobs) {
      job.attempts=group.attempts;
      if(!stopped)await report(job,code,error);
      finish(job,stopped?{action:'stopped'}:{action:'degraded',code});
    }
  }
  async function attempt(group) {
    if(stopped)return;
    group.attempts++;
    const first=group.jobs.values().next().value;
    if(!first)return;
    const {guild,guildId}=first;
    try {
      if(guild.id!==guildId)throw new Error('Deletion server identity changed');
      const me=await guild.members.fetchMe({force:true});
      if(stopped)return;
      if(guild.id!==guildId)throw new Error('Deletion server identity changed');
      if(!me||!ID.test(me.id||'')||me.guild?.id!==guildId||me.id!==guild.client?.user?.id||
          !me.permissions?.has(PermissionFlagsBits.ViewAuditLog)) {
        await degradeGroup(group,'missing_view_audit_log');return;
      }
      const logs=await guild.fetchAuditLogs({type:group.action,limit:limits.auditLimit});
      if(stopped)return;
      if(guild.id!==guildId)throw new Error('Deletion server identity changed');
      if(!logs?.entries||typeof logs.entries.values!=='function')throw new Error('Audit log response is unavailable');
      const entries=[];
      for(const entry of logs.entries.values()) {
        entries.push(entry);if(entries.length===limits.auditLimit)break;
      }
      // Include deletions received while the shared member/audit lookups were
      // awaiting I/O. One action-filtered poll services the whole bounded wave.
      for(const job of [...group.jobs]) {
        if(stopped)return;
        if(job.guild.id!==job.guildId)throw new Error('Deletion server identity changed');
        job.attempts=group.attempts;
        const matches=entries.filter(entry=>corroborates(entry,job,now()));
        const entry=matches.find(item=>ID.test(item.executorId||'')&&
          (item.executor?.id===undefined||item.executor.id===item.executorId));
        if(!entry) {
          if(!matches.length&&!job.kind.endsWith('_delete')&&job.attempts>=2){
            finish(job,{action:'unattributed'});continue;
          }
          job.failureCode=matches.length?'missing_executor':'audit_entry_missing';continue;
        }
        // Do not retry an uncertain defense response. recordSignal owns the
        // durable audit-ID dedupe; a subsequent Gateway audit can consult it.
        try {await handle(entry,job.guild);}
        catch(error) {
          await report(job,'defense_response_failed',error);
          finish(job,{action:'degraded',code:'defense_response_failed'});continue;
        }
        finish(job,stopped?{action:'stopped'}:{action:'correlated',auditId:entry.id});
      }
      if(group.attempts===limits.maxAttempts) {
        for(const job of group.jobs) {
          const code=job.failureCode||'audit_entry_missing';
          await report(job,code);finish(job,{action:'degraded',code});
        }
      }
    } catch(error) {
      first.attempts=group.attempts;
      await report(first,'audit_lookup_failed',error);
      if(group.attempts===limits.maxAttempts)await degradeGroup(group,'audit_lookup_failed',error);
    }
  }
  function drain() {
    if(stopped)return;
    while(active<limits.maxActive) {
      const state=[...guilds.values()].find(row=>!row.running&&row.ready.length);
      if(!state)return;
      const group=state.ready.shift();state.running=true;group.running=true;active++;
      void attempt(group).then(()=>{
        if(stopped||!group.jobs.size)return;
        group.timer=schedule(()=>{
          group.timer=null;
          if(stopped||!group.jobs.size)return;
          state.ready.push(group);drain();
        },RETRY_DELAYS[group.attempts-1]);
        group.timer?.unref?.();
      }).catch(async error=>{
        const first=group.jobs.values().next().value;
        if(first) {
          log('warn','deletion_audit_monitor_failed',{guildId:first.guildId,error:sanitizeText(error?.message||error).slice(0,300)});
          await degradeGroup(group,'monitor_failed',error);
        }
      }).finally(()=>{
        active--;state.running=false;group.running=false;
        if(!group.jobs.size&&state.groups.get(group.action)===group)state.groups.delete(group.action);
        if(!state.total)guilds.delete(group.guildId);
        drain();
      });
    }
  }
  function onDelete(object,action,kind) {
    const guild=object?.guild,guildId=guild?.id,targetId=object?.id,at=now();
    if(typeof kind!=='string'||!ID.test(guildId||'')||!ID.test(targetId||'')||
        (object.guildId!==undefined&&object.guildId!==guildId)||
        !Number.isSafeInteger(at)||at<1)return Promise.resolve({action:'ignored'});
    if(stopped)return Promise.resolve({action:'stopped'});
    if(at-lastPruned>=1000)prune(at);
    const key=`${guildId}:${kind}:${targetId}`+(kind.endsWith('_delete')?'':':'+Math.floor(at/500)),remembered=deleted.get(key);
    if(remembered&&(remembered.pending||remembered.until>at))return Promise.resolve({action:'duplicate'});
    if(remembered)deleted.delete(key);
    const state=guilds.get(guildId)||{ready:[],groups:new Map(),running:false,total:0};
    if(pending>=limits.maxPending||state.total>=limits.maxGuildPending||deleted.size>=limits.maxDeletedIds) {
      // The report function reserves its bounded slot synchronously before its
      // first await, so simultaneous overflows cannot defeat the warning cap.
      void report({guild,guildId,targetId,kind,receivedAt:at},'capacity').catch(error=>
        log('warn','deletion_audit_monitor_failed',{guildId,error:sanitizeText(error?.message||error).slice(0,300)}));
      return Promise.resolve({action:'capacity'});
    }
    return new Promise(resolve=>{
      let group=state.groups.get(action);
      if(!group||group.attempts>=limits.maxAttempts||!group.jobs.size) {
        group={guildId,action,jobs:new Set(),attempts:0,timer:null,running:false};
        state.groups.set(action,group);state.ready.push(group);
      }
      const job={guild,guildId,targetId,kind,action,receivedAt:at,key,state,group,resolve,attempts:0,done:false};
      deleted.set(key,{pending:true,until:at+RETENTION_MS});jobs.add(job);pending++;state.total++;
      group.jobs.add(job);guilds.set(guildId,state);drain();
    });
  }
  function stop() {
    stopped=true;
    for(const state of guilds.values())for(const group of state.groups.values())if(group.timer!==null)cancel(group.timer);
    for(const job of jobs)finish(job,{action:'stopped'});
    for(const state of guilds.values())state.ready=[];
    guilds.clear();deleted.clear();notices.clear();
  }
  return {correlate:onDelete,onChannelDelete:channel=>onDelete(channel,AuditLogEvent.ChannelDelete,'channel_delete'),
    onRoleDelete:role=>onDelete(role,AuditLogEvent.RoleDelete,'role_delete'),stop,
    stateSizes:()=>({pending,active,guilds:guilds.size,deletedIds:deleted.size,reporting,
      timers:[...guilds.values()].reduce((total,state)=>total+[...state.groups.values()].filter(group=>group.timer!==null).length,0)})};
}
