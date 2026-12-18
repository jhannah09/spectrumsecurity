import {createHash,randomUUID} from 'node:crypto';
import {PermissionFlagsBits as P} from 'discord.js';
import {getPool as defaultGetPool} from '../db.js';
import {withGuildLock as defaultLock,createGuildLock} from '../defense-lock.js';
import {log as defaultLog,sanitizeText} from '../logger.js';
import {evaluateSpamScore} from './spam-score.js';
import {eligibleForSpamEnforcement} from './spam-policy.js';
import {sendSecurityAlert} from '../alerts/dispatcher.js';

const ID=/^[1-9]\d{15,21}$/,UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const MAX_AGE_MS=180_000,MAX_MESSAGES=1000;
const on=value=>value===true||value===1;
const safe=error=>sanitizeText(String(error?.message||error)).slice(0,300);
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;
function data(object,fields) {
  if(!object||typeof object!=='object'||Array.isArray(object)||![Object.prototype,null].includes(Object.getPrototypeOf(object)))throw new Error('Invalid cleanup metadata object');
  const props=Object.getOwnPropertyDescriptors(object);
  if(Reflect.ownKeys(props).length!==fields.length||fields.some(key=>!Object.hasOwn(props,key)||!Object.hasOwn(props[key],'value'))||
      Reflect.ownKeys(props).some(key=>typeof key!=='string'||!fields.includes(key)))throw new Error('Invalid cleanup metadata fields');
  return Object.fromEntries(fields.map(key=>[key,props[key].value]));
}
function array(input,maximum,copy) {
  if(!Array.isArray(input)||input.length<1||input.length>maximum)throw new Error('Cleanup evidence budget exceeded');
  const props=Object.getOwnPropertyDescriptors(input);
  if(Reflect.ownKeys(props).some(key=>typeof key!=='string'||(key!=='length'&&!/^(0|[1-9]\d*)$/.test(key))||!Object.hasOwn(props[key],'value')))throw new Error('Cleanup evidence must contain data values');
  return Array.from({length:input.length},(_,index)=>{
    if(!Object.hasOwn(props,String(index)))throw new Error('Cleanup evidence cannot contain holes');
    return copy(props[index].value);
  });
}
function snowflake(value) {
  if(typeof value!=='string'||!ID.test(value)||BigInt(value)>(1n<<64n)-1n)throw new Error('Cleanup requires canonical Discord IDs');
  return value;
}
function timestamp(id){return Number((BigInt(id)>>22n)+1420070400000n);}
function normalize(input,at) {
  const value=data(input,['actorId','membershipMs','accountType','triggeredAt','policy','bursts','messages']);
  snowflake(value.actorId);
  if(!['bot','user'].includes(value.accountType)||!Number.isSafeInteger(value.membershipMs)||value.membershipMs<1||
      !Number.isSafeInteger(value.triggeredAt)||value.triggeredAt<value.membershipMs||!Number.isSafeInteger(at)||
      value.triggeredAt>at||at-value.triggeredAt>MAX_AGE_MS)throw new Error('Cleanup trigger or membership is stale or invalid');
  const policy=data(value.policy,['threshold','windowSeconds','scoreThreshold','scoreWindowSeconds']);
  const bursts=array(value.bursts,10,item=>({messageIds:array(data(item,['messageIds']).messageIds,100,snowflake)}));
  const scored=evaluateSpamScore(bursts,policy,value.triggeredAt,value.membershipMs);
  if(!scored.qualifies||scored.messageIds.length!==bursts.reduce((sum,burst)=>sum+burst.messageIds.length,0))throw new Error('Cleanup needs a qualifying complete spam score');
  const messages=array(value.messages,MAX_MESSAGES,item=>{
    const pair=data(item,['messageId','channelId']);snowflake(pair.messageId);snowflake(pair.channelId);return pair;
  });
  const seen=new Set(messages.map(item=>item.messageId));
  if(seen.size!==messages.length||messages.length!==scored.messageIds.length||scored.messageIds.some(id=>!seen.has(id)))throw new Error('Cleanup channel mapping must exactly match the scored message IDs');
  return {...value,policy,bursts:scored.bursts,messages};
}
function fingerprint(guildId,payload) {
  return createHash('sha256').update(JSON.stringify({guildId,actorId:payload.actorId,membershipMs:payload.membershipMs,
    messages:[...payload.messages].sort((a,b)=>a.messageId.localeCompare(b.messageId))})).digest('hex');
}
function resultFor(payload) {
  return {items:payload.messages.map(item=>({...item,status:'pending'})),summary:{deleted:0,already_absent:0,skipped:0,failed:0,unknown:0}};
}
function summarize(result) {
  for(const key of Object.keys(result.summary))result.summary[key]=0;
  for(const item of result.items)if(Object.hasOwn(result.summary,item.status))result.summary[item.status]++;
  return result;
}
function skipRemaining(result,reason) {
  for(const item of result.items)if(item.status==='pending')Object.assign(item,{status:'skipped',reason});
  return summarize(result);
}
class CleanupDisabled extends Error {}

/** Separate bounded message cleanup. Shared defense locks cover only short SQL
 * plans/CAS operations: no message lookup or deletion can delay urgent bans. */
export function createSpamCleanup(services={}) {
  const getPool=services.getPool||defaultGetPool,
    lock=services.withGuildLock||(services.getPool?createGuildLock({getPool}):defaultLock),
    now=services.now||Date.now,log=services.log||defaultLog;
  const maxActive=services.maxActive??2,maxQueued=services.maxQueued??100;
  if(!Number.isSafeInteger(maxActive)||maxActive<1||!Number.isSafeInteger(maxQueued)||maxQueued<0)throw new Error('Invalid cleanup queue bounds');
  const queue=[],jobs=new Map(),activeGuilds=new Set(),reservedGuilds=new Map(),waiters=[];let active=0,reserved=0,stopped=false;
  const idle=()=>{if(!jobs.size&&!reserved){for(const resolve of waiters.splice(0))resolve();}};
  const whenIdle=()=>!jobs.size&&!reserved?Promise.resolve():new Promise(resolve=>waiters.push(resolve));
  async function policy(db,guildId,payload) {
    const [[row]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guildId]);
    if(!row||!on(row.enabled)||!on(row.spam_enabled)||!on(row.spam_delete_messages))throw new CleanupDisabled('Message cleanup is disabled by current server settings');
    const expected=payload.policy;
    if(Number(row.spam_threshold)!==expected.threshold||Number(row.spam_window_seconds)!==expected.windowSeconds||
        Number(row.spam_score_threshold??100)!==expected.scoreThreshold||Number(row.spam_score_window_seconds??60)!==expected.scoreWindowSeconds)
      throw new CleanupDisabled('Spam scoring policy changed before cleanup');
    if(now()-payload.triggeredAt>MAX_AGE_MS)throw new CleanupDisabled('Cleanup evidence expired');
  }
  async function persist(job,status,result,error=null,expected='running') {
    summarize(result);
    const [changed]=await getPool().execute(`UPDATE spam_cleanup_jobs SET status=?,result=?,last_error=?,updated_ms=?
      WHERE guild_id=? AND id=? AND status=?`,[status,JSON.stringify(result),error?safe(error):null,now(),job.guild.id,job.id,expected]);
    if(changed.affectedRows!==1)throw new Error('Cleanup journal transition could not be confirmed');
  }
  async function report(job,status,result,error=null,notify=true) {
    const details={jobId:job.id,status,...result.summary,...(error?{error:safe(error)}:{})};
    const work=[
      Promise.resolve().then(()=>getPool().execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
        [job.guild.id,job.payload.actorId,'spam_cleanup_result',JSON.stringify(details)]))];
    if(notify)work.push(Promise.resolve().then(()=>(services.sendSecurityAlert||sendSecurityAlert)(job.guild,'spam',
        `Spectrum Security spam cleanup: ${status}. Deleted: ${result.summary.deleted}; already absent: ${result.summary.already_absent}; `+
        `skipped: ${result.summary.skipped}; failed: ${result.summary.failed}; uncertain: ${result.summary.unknown}. Job: ${job.id}. `+
        'Skipped or failed messages require review of channel access and Manage Messages permissions.')));
    const outcomes=await Promise.allSettled(work);
    for(let index=0;index<outcomes.length;index++)if(outcomes[index].status==='rejected')
      log('warn','spam_cleanup_reporting_failed',{guildId:job.guild.id,jobId:job.id,destination:index===0?'journal':'alert',error:safe(outcomes[index].reason)});
  }
  async function guard(guild,payload) {
    const fresh=await guild.fetch();
    if(!fresh||fresh.id!==guild.id||!ID.test(fresh.ownerId||'')||!ID.test(fresh.client?.user?.id||''))throw new CleanupDisabled('Fresh cleanup server identity is unavailable');
    if(payload.actorId===fresh.ownerId||payload.actorId===fresh.client.user.id)throw new CleanupDisabled('The server owner and Spectrum Security are excluded from automatic cleanup');
    await fresh.roles.fetch();
    const me=await fresh.members.fetchMe({force:true});
    if(me?.id!==fresh.client.user.id||me.guild?.id!==fresh.id)throw new CleanupDisabled('Fresh Spectrum Security membership is unavailable');
    try {
      const actor=await fresh.members.fetch({user:payload.actorId,force:true});
      if(!actor||actor.id!==payload.actorId||actor.guild?.id!==fresh.id||actor.joinedTimestamp!==payload.membershipMs||
          actor.user?.bot!==(payload.accountType==='bot'))throw new CleanupDisabled('Current cleanup actor membership changed');
      if(payload.accountType==='user'&&!eligibleForSpamEnforcement(actor,me.id))throw new CleanupDisabled('Human staff is exempt from automatic spam cleanup');
    } catch(error) {if(Number(error?.code)!==10007)throw error;}
    return {fresh,me};
  }
  async function channelFor(guild,me,id) {
    const channel=await guild.channels.fetch(id,{force:true});
    if(!channel||channel.id!==id||(channel.guildId??channel.guild?.id)!==guild.id||!channel.messages?.fetch||!channel.messages?.delete||typeof channel.bulkDelete!=='function'||channel.isDMBased?.())
      throw new CleanupDisabled('The exact guild message channel is unavailable');
    if(!channel.permissionsFor(me)?.has([P.ViewChannel,P.ReadMessageHistory,P.ManageMessages]))throw new CleanupDisabled('Cleanup needs View Channel, Read Message History and Manage Messages in this channel');
    return channel;
  }
  function validMessage(message,item,guild,payload) {
    return message?.id===item.messageId&&message.guildId===guild.id&&message.channelId===item.channelId&&
      message.author?.id===payload.actorId&&message.author.bot===(payload.accountType==='bot')&&!message.system&&!message.webhookId&&
      message.createdTimestamp===timestamp(item.messageId)&&message.createdTimestamp>=payload.membershipMs&&message.createdTimestamp<=payload.triggeredAt;
  }
  async function run(job) {
    let payload,result,claimed=false;
    try {
      payload=normalize(job.payload,now());result=resultFor(payload);
      await lock(job.guild.id,async db=>{
        const [[row]]=await db.execute('SELECT * FROM spam_cleanup_jobs WHERE guild_id=? AND id=?',[job.guild.id,job.id]);
        if(!row||row.status!=='planned'||row.actor_id!==payload.actorId||row.fingerprint!==fingerprint(job.guild.id,payload))return;
        await policy(db,job.guild.id,payload);
        const [changed]=await db.execute(`UPDATE spam_cleanup_jobs SET status=?,result=?,last_error=?,updated_ms=?
          WHERE guild_id=? AND id=? AND status=?`,['running',JSON.stringify(result),null,now(),job.guild.id,job.id,'planned']);
        claimed=changed.affectedRows===1;
      },{priority:10});
      if(!claimed)return;
      const grouped=new Map();
      for(const item of result.items){if(!grouped.has(item.channelId))grouped.set(item.channelId,[]);grouped.get(item.channelId).push(item);}
      for(const [channelId,items] of grouped) {
        if(stopped)break;
        let channel,authorization;
        try {authorization=await guard(job.guild,payload);channel=await channelFor(authorization.fresh,authorization.me,channelId);}
        catch(error){for(const item of items)Object.assign(item,{status:'skipped',reason:safe(error)});continue;}
        const verified=[];
        for(const item of items) {
          if(stopped||now()-payload.triggeredAt>MAX_AGE_MS)break;
          try {
            const message=await channel.messages.fetch({message:item.messageId,force:true,cache:false});
            if(!validMessage(message,item,authorization.fresh,payload))Object.assign(item,{status:'skipped',reason:'Fetched message identity does not match scored evidence'});
            else verified.push(item);
          } catch(error){Object.assign(item,{status:Number(error?.code)===10008?'already_absent':'skipped',reason:Number(error?.code)===10008?'Message was already absent':safe(error)});}
        }
        for(let offset=0;offset<verified.length;offset+=100) {
          const batch=verified.slice(offset,offset+100);
          if(stopped)break;
          // Refetch permissions/owner/membership and policy after message reads;
          // copied cache objects and revoked settings cannot authorize writes.
          try {
            await policy(getPool(),job.guild.id,payload);
            authorization=await guard(job.guild,payload);channel=await channelFor(authorization.fresh,authorization.me,channelId);
            await policy(getPool(),job.guild.id,payload);
          } catch(error){for(const item of batch)Object.assign(item,{status:'skipped',reason:safe(error)});continue;}
          if(stopped)break;
          for(const item of batch)item.status='running';
          await persist(job,'running',result);
          try {
            if(batch.length===1)await channel.messages.delete(batch[0].messageId);
            else await channel.bulkDelete(batch.map(item=>item.messageId));
            for(const item of batch)item.status='deleted';
          } catch(error) {
            const absent=batch.length===1&&Number(error?.code)===10008,
              rejected=[50001,50013,50034,10003].includes(Number(error?.code));
            for(const item of batch)Object.assign(item,{status:absent?'already_absent':rejected?'failed':'unknown',reason:safe(error)});
            if(!absent&&!rejected){skipRemaining(result,'A prior deletion outcome is uncertain');await persist(job,'review',result,error);await report(job,'review',result,error);return;}
          }
          await persist(job,'running',result);
        }
      }
      skipRemaining(result,stopped?'Cleanup stopped before deletion':'Cleanup evidence or channel was unavailable');
      const status=result.summary.unknown?'review':result.summary.failed||result.summary.skipped?
        result.summary.deleted||result.summary.already_absent?'partial':'skipped':'applied';
      await persist(job,status,result);
      await report(job,status,result);
      log(status==='applied'?'info':'warn','spam_cleanup_result',{guildId:job.guild.id,actorId:payload.actorId,jobId:job.id,status,...result.summary});
    } catch(error) {
      if(!result)result=job.payload?.messages?resultFor(job.payload):{items:[],summary:{deleted:0,already_absent:0,skipped:0,failed:0,unknown:0}};
      // A request might have succeeded before its receipt failed. Preserve its
      // running intent as uncertain; never create a fresh automatic request.
      for(const item of result.items)if(item.status==='running')Object.assign(item,{status:'unknown',reason:'Deletion outcome needs review'});
      skipRemaining(result,safe(error));
      const status=claimed?'review':error instanceof CleanupDisabled?'skipped':'review';
      try {await persist(job,status,result,error,claimed?'running':'planned');await report(job,status,result,error);}catch { /* A durable running/planned record remains for review. */ }
      log('warn','spam_cleanup_needs_review',{guildId:job.guild.id,jobId:job.id,error:safe(error)});
    }
  }
  function drain() {
    while(!stopped&&active<maxActive) {
      const index=queue.findIndex(job=>!activeGuilds.has(job.guild.id));if(index<0)return;
      const [job]=queue.splice(index,1);active++;activeGuilds.add(job.guild.id);
      void run(job).catch(error=>log('warn','spam_cleanup_worker_failed',{guildId:job.guild.id,jobId:job.id,error:safe(error)}))
        .finally(()=>{active--;activeGuilds.delete(job.guild.id);jobs.delete(job.id);drain();idle();});
    }
  }
  function schedule(job) {
    if(jobs.has(job.id))return false;
    jobs.set(job.id,job);queue.push(job);drain();return true;
  }
  async function enqueueSpamCleanup(guild,input) {
    if(stopped)return {status:'stopped'};
    const immediate=active+reserved<maxActive&&!reservedGuilds.has(guild?.id)&&!activeGuilds.has(guild?.id)&&!queue.some(job=>job.guild.id===guild?.id);
    if(jobs.size+reserved>=maxActive+maxQueued||(!immediate&&queue.length+reserved>=maxQueued))return {status:'capacity'};
    reserved++;
    reservedGuilds.set(guild?.id,(reservedGuilds.get(guild?.id)||0)+1);
    try {
      if(!guild||!ID.test(guild.id||''))throw new Error('Invalid cleanup guild');
      const payload=normalize(input,now()),hash=fingerprint(guild.id,payload);
      const planned=await lock(guild.id,async db=>{
        await policy(db,guild.id,payload);
        const [[old]]=await db.execute('SELECT * FROM spam_cleanup_jobs WHERE guild_id=? AND fingerprint=?',[guild.id,hash]);
        if(old)return {id:old.id,status:old.status,duplicate:true,payload:parse(old.payload)};
        const id=randomUUID(),at=now();
        await db.beginTransaction();
        try {
          await db.execute(`INSERT INTO spam_cleanup_jobs
            (id,guild_id,actor_id,fingerprint,membership_ms,triggered_ms,status,payload,created_ms,updated_ms)
            VALUES (?,?,?,?,?,?,'planned',?,?,?)`,[id,guild.id,payload.actorId,hash,payload.membershipMs,payload.triggeredAt,JSON.stringify(payload),at,at]);
          await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
            [guild.id,payload.actorId,'spam_cleanup_planned',JSON.stringify({jobId:id,membershipMs:payload.membershipMs,
              count:payload.messages.length,score:evaluateSpamScore(payload.bursts,payload.policy,payload.triggeredAt,payload.membershipMs).score})]);
          await db.commit();
        } catch(error){await db.rollback();throw error;}
        return {id,status:'planned',duplicate:false,payload};
      },{priority:10});
      if(!UUID.test(planned.id||''))throw new Error('Cleanup job identity is invalid');
      if(planned.status!=='planned'||jobs.has(planned.id))return {status:planned.status,jobId:planned.id,duplicate:true};
      if(stopped)return {status:'planned',jobId:planned.id};
      schedule({id:planned.id,guild,payload:planned.payload});
      return {status:'queued',jobId:planned.id,duplicate:planned.duplicate};
    } catch(error) {
      log('warn','spam_cleanup_plan_failed',{guildId:guild?.id,error:safe(error)});
      return {status:error instanceof CleanupDisabled?'disabled':'review',message:safe(error)};
    } finally {
      reserved--;const count=(reservedGuilds.get(guild?.id)||1)-1;
      if(count)reservedGuilds.set(guild?.id,count);else reservedGuilds.delete(guild?.id);
      idle();
    }
  }
  async function reconcileSpamCleanup(client) {
    if(stopped)return {queued:0};
    let queued=0;
    try {
      const [rows]=await getPool().execute("SELECT * FROM spam_cleanup_jobs WHERE status='planned' ORDER BY updated_ms LIMIT 10");
      for(const row of rows) {
        if(stopped||jobs.size+reserved>=maxActive+maxQueued)break;
        if(!UUID.test(row.id||'')||!ID.test(row.guild_id||''))continue;
        try {
          const payload=normalize(parse(row.payload),now());
          if(row.actor_id!==payload.actorId||row.fingerprint!==fingerprint(row.guild_id,payload))throw new Error('Cleanup journal evidence identity changed');
          const guild=client.guilds.cache?.get(row.guild_id)||await client.guilds.fetch(row.guild_id);
          const result=await enqueueSpamCleanup(guild,payload);
          if(result.status==='queued')queued++;
          else if(result.status==='disabled') {
            const receipt=skipRemaining(resultFor(payload),'Cleanup disabled before restart reconciliation');
            await persist({id:row.id,guild},'skipped',receipt,result.message,'planned');
            await report({id:row.id,guild,payload},'skipped',receipt,result.message);
          }
        } catch(error) {
          let payload,result={items:[],summary:{deleted:0,already_absent:0,skipped:0,failed:0,unknown:0}};
          try {const stored=parse(row.payload);payload=normalize(stored,stored.triggeredAt);result=skipRemaining(resultFor(payload),safe(error));}catch { /* Malformed rows have no trusted per-ID receipt. */ }
          const job={id:row.id,guild:{id:row.guild_id},payload:payload||{actorId:row.actor_id}};
          const expired=payload&&payload.triggeredAt<=now()&&now()-payload.triggeredAt>MAX_AGE_MS;
          await persist(job,expired?'skipped':'review',result,error,'planned');
          await report(job,expired?'skipped':'review',result,error,false);
          log('warn','spam_cleanup_reconcile_needs_review',{guildId:row.guild_id,jobId:row.id,error:safe(error)});
        }
      }
    } catch(error){log('warn','spam_cleanup_reconcile_failed',{error:safe(error)});}
    return {queued};
  }
  function stop(){stopped=true;for(const job of queue.splice(0))jobs.delete(job.id);idle();return whenIdle();}
  return {enqueueSpamCleanup,reconcileSpamCleanup,stop,whenIdle,
    stateSizes:()=>({active,queued:queue.length,reserved,jobs:jobs.size,guilds:activeGuilds.size})};
}
const cleanup=createSpamCleanup();
export const enqueueSpamCleanup=cleanup.enqueueSpamCleanup;
export const reconcileSpamCleanup=cleanup.reconcileSpamCleanup;
export const stopSpamCleanup=cleanup.stop;
