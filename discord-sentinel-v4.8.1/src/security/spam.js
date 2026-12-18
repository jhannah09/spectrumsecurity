import { PermissionFlagsBits } from 'discord.js';
import { guildConfig as cachedGuildConfig } from '../db.js';
import { withGuildLock as guildLock } from '../defense-lock.js';
import { eligibleForSpamEnforcement } from './spam-policy.js';
import { evaluateSpamScore,SPAM_SCORE_LIMITS } from './spam-score.js';
import { log as defaultLog } from '../logger.js';
import { sendSecurityAlert } from '../alerts/dispatcher.js';
import {enqueueSpamCleanup as defaultCleanup} from './spam-cleanup.js';

const TIMEOUT_MS=5*60_000,RETENTION_MS=120_000,MAX_DRAIN_BURSTS=10;
const ID=/^[1-9]\d{15,21}$/;
const enabled=value=>value===true||value===1;
function settings(row) {
  if(!row||!enabled(row.enabled)||!enabled(row.spam_enabled))return null;
  const threshold=Number(row.spam_threshold),windowSeconds=Number(row.spam_window_seconds),
    scoreThreshold=Number(row.spam_score_threshold??100),scoreWindowSeconds=Number(row.spam_score_window_seconds??60);
  if(!Number.isSafeInteger(threshold)||threshold<5||threshold>100||
      !Number.isSafeInteger(windowSeconds)||windowSeconds<3||windowSeconds>60||
      !Number.isSafeInteger(scoreThreshold)||scoreThreshold<60||scoreThreshold>600||
      !Number.isSafeInteger(scoreWindowSeconds)||scoreWindowSeconds<10||scoreWindowSeconds>120||
      !['log','timeout','ban'].includes(row.spam_action))return null;
  return {threshold,windowSeconds,scoreThreshold,scoreWindowSeconds,action:row.spam_action,
    key:`${threshold}:${windowSeconds}:${scoreThreshold}:${scoreWindowSeconds}:${row.spam_action}`};
}
async function countTimeouts(db,guildId,userId,membership,at){
  const [[row]]=await db.execute(
    `SELECT COUNT(*) total FROM security_events WHERE guild_id=? AND actor_id=? AND event_type='heat_timeout'
     AND CAST(JSON_VALUE(details,'$.membership') AS UNSIGNED)=?
     AND CAST(JSON_VALUE(details,'$.at') AS UNSIGNED)>?`,
    [guildId,userId,membership,at-86400000]);
  return Number(row.total);
}
function messageTime(id) {
  if(typeof id!=='string'||!ID.test(id))return null;
  const value=BigInt(id);
  if(value>(1n<<64n)-1n||value.toString()!==id)return null;
  return Number((value>>22n)+1420070400000n);
}

/** Metadata-only disjoint bursts feed a decaying score. State belongs to one
 * Gateway process; MySQL records score evidence and intent before a timeout.
 * Explicit bans are handled by the shared bot/user monitor, never twice here. */
export function createSpamMonitor(services={}) {
  const configFor=services.guildConfig||cachedGuildConfig,lock=services.withGuildLock||guildLock,
    now=services.now||Date.now,log=services.log||defaultLog;
  const cleanup=services.enqueueSpamCleanup||defaultCleanup;
  const maxUsers=services.maxUsers??30_000,maxMessages=services.maxMessages??100_000;
  if(!Number.isSafeInteger(maxUsers)||maxUsers<1||!Number.isSafeInteger(maxMessages)||maxMessages<1)
    throw new Error('Spam state limits must be positive integers');
  const users=new Map(),cooldown=new Map(),messages=new Map(),capacityNotices=new Map();let lastPrune=-Infinity;
  function pruneSpamCounters(at=now()) {
    for(const [key,row] of users)if(!row.pending&&at-row.lastSeen>RETENTION_MS)users.delete(key);
    for(const [key,until] of cooldown)if(until<=at)cooldown.delete(key);
    for(const [id,until] of messages)if(until<=at)messages.delete(id);
    for(const [event,until] of capacityNotices)if(until<=at)capacityNotices.delete(event);
    lastPrune=at;
  }
  function capacity(event,guildId,at) {
    if((capacityNotices.get(event)||0)>at)return;
    capacityNotices.set(event,at+60_000);log('warn',event,{guildId});
  }
  async function journal(db,guildId,userId,event,details) {
    await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
      [guildId,userId,event,JSON.stringify(details)]);
  }
  function pruneRow(row,current,at) {
    row.samples=row.samples.filter(sample=>sample.at>=at-current.windowSeconds*1000&&sample.at<=at);
    row.bursts=row.bursts.filter(burst=>burst.messageIds.every(id=>messageTime(id)>at-current.scoreWindowSeconds*1000));
    pruneChannels(row);
  }
  function pruneChannels(row) {
    const retained=new Set([...row.samples.map(sample=>sample.id),...row.bursts.flatMap(burst=>burst.messageIds)]);
    for(const id of row.channels.keys())if(!retained.has(id))row.channels.delete(id);
  }
  function cleanupEvidence(row,score,current,at,userId,membershipMs) {
    if(!score.qualifies||score.messageIds.some(id=>!ID.test(row.channels.get(id)||'')))return null;
    return {actorId:userId,membershipMs,accountType:'user',triggeredAt:at,
      policy:{threshold:current.threshold,windowSeconds:current.windowSeconds,
        scoreThreshold:current.scoreThreshold,scoreWindowSeconds:current.scoreWindowSeconds},
      bursts:score.bursts.map(burst=>({messageIds:[...burst.messageIds]})),
      messages:score.messageIds.map(messageId=>({messageId,channelId:row.channels.get(messageId)}))};
  }
  async function notify(guild,cfg,userId,result) {
    await (services.sendSecurityAlert||sendSecurityAlert)(guild,'spam',
      `Spectrum Security message-rate alert: member ${userId}; ${result.count} distinct messages across scored bursts. `+
      `Spam score: ${result.score}/${result.scoreThreshold}; action: ${result.action}.`,
      {fallbackChannelId:cfg.alert_channel_id});
  }
  async function onMessageSecurity(message) {
    const guild=message?.guild,userId=message?.author?.id,receivedMember=message?.member,
      membershipMs=receivedMember?.joinedTimestamp,messageId=message?.id,created=message?.createdTimestamp,
      ownId=message?.client?.user?.id,channelId=message?.channelId??message?.channel?.id;
    if(!guild||!userId||message.author.bot||message.system||message.webhookId||!receivedMember||
        receivedMember.id!==userId)return {action:'ignored'};
    const at=now(),idTime=messageTime(messageId);
    if(!Number.isSafeInteger(at)||!Number.isSafeInteger(created)||idTime===null||created!==idTime||
        created<at-RETENTION_MS||created>at)return {action:'stale_message'};
    const cfg=await configFor(guild.id),candidate=settings(cfg);
    if(!candidate||!eligibleForSpamEnforcement(receivedMember,ownId))return {action:'disabled_or_exempt'};
    if(candidate.action==='ban')return {action:'ban_deferred'};
    if(!Number.isSafeInteger(membershipMs)||membershipMs<1||membershipMs>created)return {action:'membership_changed'};
    if(at-lastPrune>=60_000)pruneSpamCounters(at);
    const messageKey=`${guild.id}:${messageId}`;
    if(messages.has(messageKey))return {action:'duplicate'};
    if(messages.size>=maxMessages) {
      pruneSpamCounters(at);
      if(messages.size>=maxMessages){capacity('spam_dedupe_capacity',guild.id,at);return {action:'capacity'};}
    }
    messages.set(messageKey,at+RETENTION_MS);
    const key=`${guild.id}:${userId}`;let row=users.get(key);
    if(!row&&users.size>=maxUsers) {
      pruneSpamCounters(at);
      if(users.size>=maxUsers){capacity('spam_counter_capacity',guild.id,at);return {action:'capacity'};}
    }
    if(row&&row.membershipMs!==membershipMs) {
      if(row.pending||row.membershipMs>membershipMs)return {action:'membership_changed'};
      row=null;cooldown.delete(key);
    }
    if(!row){row={membershipMs,policyKey:candidate.key,samples:[],bursts:[],channels:new Map(),pending:false,lastSeen:at};users.set(key,row);}
    if(row.policyKey!==candidate.key) {
      if(row.pending)return {action:'policy_changed'};
      row.samples=[];row.bursts=[];row.channels.clear();row.policyKey=candidate.key;cooldown.delete(key);
    }
    row.lastSeen=at;
    if((cooldown.get(key)||0)>at)return {action:'cooldown'};
    pruneRow(row,candidate,at);
    // Keep one bounded pending cohort beside the ten scored cohorts. Otherwise
    // a full, partially decayed score would reject every message needed to roll
    // an older burst out. Only ten cohorts/1000 IDs enter score evaluation.
    if(row.samples.length+row.bursts.reduce((sum,burst)=>sum+burst.messageIds.length,0)>=
        SPAM_SCORE_LIMITS.maxMessages+candidate.threshold) {
      capacity('spam_score_capacity',guild.id,at);
      if(row.pending||row.samples.length<candidate.threshold)return {action:'capacity'};
      // A previous bounded drain may have left a complete cohort ready. Process
      // it even at capacity; the newly received message is not reused as proof.
    } else {
      row.samples.push({id:messageId,at:created});
      if(ID.test(channelId||''))row.channels.set(messageId,channelId);
    }
    if(row.pending)return {action:'pending'};
    if(row.samples.length<candidate.threshold)return {action:'below_threshold'};
    row.pending=true;
    try {
      let last,produced=0;
      for(let index=0;index<MAX_DRAIN_BURSTS;index++) {
        const result=await lock(guild.id,async db=>{
          const [[fresh]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guild.id]);
          const current=settings(fresh);
          if(!current)return {action:'disabled',cfg:fresh};
          if(current.action==='ban'){cooldown.delete(key);return {action:'ban_deferred',cfg:fresh};}
          if(row.policyKey!==current.key) {
            row.samples=[];row.bursts=[];row.channels.clear();row.policyKey=current.key;cooldown.delete(key);
            return {action:'policy_changed',cfg:fresh};
          }
          const evaluatedAt=now();pruneRow(row,current,evaluatedAt);
          if(row.samples.length<current.threshold)return {action:'policy_changed',cfg:fresh};
          row.samples.sort((a,b)=>a.at-b.at||(BigInt(a.id)<BigInt(b.id)?-1:1));
          const burst=row.samples.slice(0,current.threshold),used=new Set(burst.map(sample=>sample.id));
          row.samples=row.samples.filter(sample=>!used.has(sample.id));
          if(row.bursts.length===SPAM_SCORE_LIMITS.maxBursts)row.bursts.shift();
          row.bursts.push({messageIds:burst.map(sample=>sample.id)});
          let score=evaluateSpamScore(row.bursts,current,evaluatedAt,membershipMs);row.bursts=score.bursts;pruneChannels(row);
          const details={messageId:burst.at(-1).id,count:score.count,windowSeconds:current.windowSeconds,
            membershipMs,score:score.score,scoreThreshold:current.scoreThreshold,scoreWindowSeconds:current.scoreWindowSeconds,
            reasons:score.reasons,requestedAction:current.action};
          if(!score.qualifies) {
            await journal(db,guild.id,userId,'message_rate_score_updated',details);
            return {action:'score_updated',...details,cfg:fresh};
          }
          // Reserve before durable detection/REST: concurrent messages cannot
          // repeat this scored action, including an uncertain timeout outcome.
          cooldown.set(key,evaluatedAt+RETENTION_MS);
          await journal(db,guild.id,userId,'message_rate_detected',details);
          let action='logged';
          if(current.action==='timeout') {
            let member,me;
            try {
              await guild.roles.fetch();
              [member,me]=await Promise.all([
                guild.members.fetch({user:userId,force:true}),guild.members.fetchMe({force:true})
              ]);
            } catch(error) {
              action='member_lookup_failed';log('warn','spam_member_lookup_failed',{guildId:guild.id,userId,error:error.message});
            }
            if(member&&me) {
              if(membershipMs!==member.joinedTimestamp)action='membership_changed';
              else if(!eligibleForSpamEnforcement(member,ownId))action='staff_exempt';
              else if(!me.permissions?.has(PermissionFlagsBits.ModerateMembers)||!member.moderatable||
                  !member.roles?.highest||!me.roles?.highest||member.roles.highest.comparePositionTo(me.roles.highest)>=0)
                action='cannot_timeout';
              else {
                // A slow Discord lookup cannot preserve points which have
                // decayed, or authorize using policy revoked out of band.
                const [[latest]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guild.id]);
                const finalSettings=settings(latest);
                if(!finalSettings||finalSettings.action!=='timeout'||finalSettings.key!==current.key)action='policy_changed';
                else {
                  score=evaluateSpamScore(row.bursts,finalSettings,now(),membershipMs);
                  if(!score.qualifies){action='score_decayed';cooldown.delete(key);}
                  else {
                    const plannedAt=now();
                    const strikes=await (services.countTimeouts||countTimeouts)(db,guild.id,userId,membershipMs,plannedAt);
                    const duration=TIMEOUT_MS*[1,3,12][Math.min(2,strikes)];
                    const desiredUntil=plannedAt+duration,
                      previousUntil=Number(member.communicationDisabledUntilTimestamp)||0;
                    if(previousUntil>=desiredUntil)action='existing_timeout_preserved';
                    else {
                      await journal(db,guild.id,userId,'message_rate_timeout_planned',{
                        ...details,score:score.score,previousUntil,desiredUntil
                      });
                      try {await member.timeout(duration,'Spectrum Security: decaying message-spam score exceeded');action='timeout';
                        await journal(db,guild.id,userId,'heat_timeout',{membership:membershipMs,at:plannedAt,duration});}
                      catch(error){action='timeout_needs_review';log('warn','spam_timeout_needs_review',{guildId:guild.id,userId,error:error.message});}
                    }
                  }
                }
              }
            }
          }
          await journal(db,guild.id,userId,'message_rate_alert',{...details,score:score.score,action});
          const cleanupPlan=enabled(fresh.spam_delete_messages)&&
            !['membership_changed','staff_exempt','policy_changed','score_decayed'].includes(action)?
            cleanupEvidence(row,score,current,evaluatedAt,userId,membershipMs):null;
          return {action,...details,score:score.score,cfg:fresh,...(cleanupPlan?{cleanupEvidence:cleanupPlan}:{})};
        },{priority:40});
        if(result.action!=='score_updated') {
          if(result.cleanupEvidence) {
            const evidence=result.cleanupEvidence;delete result.cleanupEvidence;
            try {result.cleanup=await cleanup(guild,evidence);}
            catch(error) {
              result.cleanup={status:'review'};
              log('warn','spam_cleanup_enqueue_failed',{guildId:guild.id,userId,error:error.message});
            }
          }
          if(result.count) {
            log('warn','message_rate_alert',{guildId:guild.id,userId,count:result.count,score:result.score,action:result.action});
            try {await notify(guild,result.cfg,userId,result);}
            catch(error){log('warn','spam_alert_failed',{guildId:guild.id,userId,error:error.message});}
          }
          return result;
        }
        last=result;produced++;
        if(row.samples.length<candidate.threshold)break;
      }
      return {...last,burstsProduced:produced};
    } finally {row.pending=false;}
  }
  return {onMessageSecurity,pruneSpamCounters,
    stateSizes:()=>({users:users.size,cooldowns:cooldown.size,messages:messages.size})};
}
const monitor=createSpamMonitor();
export const onMessageSecurity=monitor.onMessageSecurity;
export const pruneSpamCounters=monitor.pruneSpamCounters;
