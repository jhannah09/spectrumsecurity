import {guildConfig as cachedGuildConfig} from '../db.js';
import {withGuildLock as guildLock} from '../defense-lock.js';
import {processDefenseSignal as processSignal} from '../discord/defense.js';
import {defenseConfig as currentDefenseConfig} from '../defense-store.js';
import {log as defaultLog} from '../logger.js';
import {eligibleForSpamEnforcement} from './spam-policy.js';
import {banMessageSpammer as banSpammer} from './spam-ban.js';
import {sendSecurityAlert} from '../alerts/dispatcher.js';
import {evaluateSpamScore,SPAM_SCORE_LIMITS} from './spam-score.js';
import {enqueueSpamCleanup as defaultCleanup} from './spam-cleanup.js';

const RETENTION_MS=120_000;
const MIN_BURST=10;
const MAX_DRAIN_BURSTS=5;
const POLICY_TTL_MS=5000;
const ID=/^[1-9]\d{15,21}$/;
const enabled=value=>value===true||value===1;
function settings(row) {
  if(!row?.enabled||!row.spam_enabled)return null;
  const threshold=Number(row.spam_threshold),windowSeconds=Number(row.spam_window_seconds);
  if(!Number.isSafeInteger(threshold)||threshold<1||threshold>100||
    !Number.isSafeInteger(windowSeconds)||windowSeconds<1||windowSeconds>60)return null;
  const explicitBan=row.spam_action==='ban';
  const scoreThreshold=Number(row.spam_score_threshold??SPAM_SCORE_LIMITS.defaultThreshold),
    scoreWindowSeconds=Number(row.spam_score_window_seconds??SPAM_SCORE_LIMITS.defaultWindowSeconds);
  if(explicitBan&&(!Number.isSafeInteger(scoreThreshold)||scoreThreshold<60||scoreThreshold>600||
      !Number.isSafeInteger(scoreWindowSeconds)||scoreWindowSeconds<10||scoreWindowSeconds>120))return null;
  return {threshold:Math.max(explicitBan?5:MIN_BURST,threshold),windowMs:windowSeconds*1000,windowSeconds,explicitBan,
    scoreThreshold,scoreWindowSeconds};
}

/** Observe account behavior, not an inferred automation flag. Bot accounts are
 * eligible by default; ordinary accounts require explicit attacker policy or
 * the separately configured spam-ban action.
 * Each signal consumes its own distinct cohort, preventing overlap/replay. */
export function createBotSpamMonitor(services={}) {
  const configFor=services.guildConfig||cachedGuildConfig,lock=services.withGuildLock||guildLock;
  const process=services.processDefenseSignal||processSignal,now=services.now||Date.now,log=services.log||defaultLog;
  const ban=services.banMessageSpammer||banSpammer;
  const cleanup=services.enqueueSpamCleanup||defaultCleanup;
  const policyFor=services.defenseConfig||currentDefenseConfig;
  const maxUsers=services.maxUsers??30_000,maxMessages=services.maxMessages??100_000,maxPolicyGuilds=services.maxPolicyGuilds??1000;
  if(![maxUsers,maxMessages,maxPolicyGuilds].every(value=>Number.isSafeInteger(value)&&value>0))
    throw new Error('Bot spam limits must be positive integers');
  const users=new Map(),messages=new Map(),capacityNotices=new Map(),policies=new Map();let lastPrune=-Infinity;
  function pruneBotSpamCounters(at=now()) {
    for(const [id,until] of messages)if(until<=at)messages.delete(id);
    for(const [key,row] of users)if(!row.pending&&at-row.lastSeen>RETENTION_MS)users.delete(key);
    for(const [event,until] of capacityNotices)if(until<=at)capacityNotices.delete(event);
    for(const [guildId,row] of policies)if(!row.pending&&row.until<=at)policies.delete(guildId);
    lastPrune=at;
  }
  function capacity(kind,guildId,at) {
    if((capacityNotices.get(kind)||0)>at)return;
    capacityNotices.set(kind,at+60_000);log('warn',kind,{guildId});
  }
  function pruneChannels(row) {
    const retained=new Set([...row.samples.map(sample=>sample.id),...row.bursts.flatMap(burst=>burst.messageIds)]);
    for(const id of row.channels.keys())if(!retained.has(id))row.channels.delete(id);
  }
  function cleanupPolicy(fresh) {
    if(!enabled(fresh.spam_delete_messages))return null;
    const result={threshold:Number(fresh.spam_threshold),windowSeconds:Number(fresh.spam_window_seconds),
      scoreThreshold:Number(fresh.spam_score_threshold??100),scoreWindowSeconds:Number(fresh.spam_score_window_seconds??60)};
    if(!Number.isSafeInteger(result.threshold)||result.threshold<5||result.threshold>100||
        !Number.isSafeInteger(result.windowSeconds)||result.windowSeconds<3||result.windowSeconds>60||
        !Number.isSafeInteger(result.scoreThreshold)||result.scoreThreshold<60||result.scoreThreshold>600||
        !Number.isSafeInteger(result.scoreWindowSeconds)||result.scoreWindowSeconds<10||result.scoreWindowSeconds>120)return null;
    return result;
  }
  function cleanupEvidence(row,scored,policy,at,actorId,membershipMs,accountIsBot) {
    if(!scored.qualifies||scored.messageIds.some(id=>!ID.test(row.channels.get(id)||'')))return null;
    return {actorId,membershipMs,accountType:accountIsBot?'bot':'user',triggeredAt:at,policy:{...policy},
      bursts:scored.bursts.map(burst=>({messageIds:[...burst.messageIds]})),
      messages:scored.messageIds.map(messageId=>({messageId,channelId:row.channels.get(messageId)}))};
  }
  async function submitCleanup(guild,result,userId) {
    if(!result.cleanupEvidence)return;
    const evidence=result.cleanupEvidence;delete result.cleanupEvidence;
    try {result.cleanup=await cleanup(guild,evidence);}
    catch(error) {
      result.cleanup={status:'review'};
      log('warn','spam_cleanup_enqueue_failed',{guildId:guild.id,userId,error:error.message});
    }
  }
  async function userPolicyCandidate(guildId,at) {
    let entry=policies.get(guildId);
    if(entry?.pending)return {allowed:await entry.pending};
    if(entry&&entry.until>at)return {allowed:entry.allowed};
    for(const [id,row] of policies)if(!row.pending&&row.until<=at)policies.delete(id);
    if(policies.size>=maxPolicyGuilds){capacity('user_spam_policy_capacity',guildId,at);return {allowed:false,capacity:true};}
    entry={allowed:false,until:at+POLICY_TTL_MS,pending:null};policies.set(guildId,entry);
    // Share one in-flight lookup per guild; a burst of messages must not become
    // a burst of database connections before the first policy read finishes.
    entry.pending=Promise.resolve().then(()=>policyFor(guildId)).then(value=>{
      entry.allowed=value?.policy?.banUserAttackers===true;return entry.allowed;
    }).catch(error=>{entry.allowed=false;log('warn','user_spam_policy_failed',{guildId,error:error.message});return false;})
      .finally(()=>{entry.pending=null;entry.until=now()+POLICY_TTL_MS;});
    return {allowed:await entry.pending};
  }
  async function onBotMessageSecurity(message) {
    // Message.member resolves through Discord's bounded member cache. Capture
    // the received membership before a database await can evict that entry.
    // The fresh member fetch below still authorizes every emitted signal.
    const guild=message?.guild,receivedMember=message?.member,userId=message?.author?.id,
      accountIsBot=message?.author?.bot,ownId=message?.client?.user?.id||guild?.client?.user?.id,
      membershipMs=receivedMember?.joinedTimestamp,messageId=message?.id,created=message?.createdTimestamp,
      channelId=message?.channelId??message?.channel?.id;
    if(!guild||typeof userId!=='string'||!userId.length||userId.length>32||typeof ownId!=='string'||!ownId||
      typeof accountIsBot!=='boolean'||userId===ownId||userId===guild.ownerId||message.system||message.webhookId||
      !receivedMember||receivedMember.id!==userId||receivedMember.user?.bot!==accountIsBot||
      typeof messageId!=='string'||!messageId.length||messageId.length>70||
      !Number.isSafeInteger(membershipMs))return {action:'ignored'};
    const at=now();
    if(!Number.isSafeInteger(at)||!Number.isSafeInteger(created)||created<at-RETENTION_MS||created>at)return {action:'stale_message'};
    const conf=settings(await configFor(guild.id));if(!conf)return {action:'disabled'};
    if(!accountIsBot&&conf.explicitBan&&!eligibleForSpamEnforcement(receivedMember,ownId))return {action:'staff_exempt'};
    if(!accountIsBot&&!conf.explicitBan){
      const candidate=await userPolicyCandidate(guild.id,at);
      if(!candidate.allowed)return {action:candidate.capacity?'capacity':'ignored'};
    }
    if(at-lastPrune>=60_000)pruneBotSpamCounters(at);
    const messageKey=`${guild.id}:${messageId}`;
    if(messages.has(messageKey))return {action:'duplicate'};
    if(messages.size>=maxMessages){pruneBotSpamCounters(at);if(messages.size>=maxMessages){capacity('bot_spam_dedupe_capacity',guild.id,at);return {action:'capacity'};}}
    const key=`${guild.id}:${userId}`;
    let row=users.get(key);
    if(!row&&users.size>=maxUsers){pruneBotSpamCounters(at);if(users.size>=maxUsers){capacity('bot_spam_user_capacity',guild.id,at);return {action:'capacity'};}}
    messages.set(messageKey,at+RETENTION_MS);
    if(row&&row.membershipMs!==membershipMs){
      // Never let a stale membership erase an in-flight/newer cohort.
      if(row.pending||row.membershipMs>membershipMs)return {action:'membership_changed'};
      row=null;
    }
    if(!row){row={membershipMs,samples:[],bursts:[],channels:new Map(),pending:false,lastSeen:at,scorePolicyKey:null,scoreWindowSeconds:120};users.set(key,row);}
    row.lastSeen=at;
    row.samples=row.samples.filter(sample=>sample.at>=at-(conf.explicitBan?RETENTION_MS:60_000)&&sample.at<=at);
    row.bursts=row.bursts.filter(burst=>Number((BigInt(burst.messageIds[0])>>22n)+1420070400000n)>at-row.scoreWindowSeconds*1000);
    pruneChannels(row);
    let retained=row.samples.length+row.bursts.reduce((total,burst)=>total+burst.messageIds.length,0);
    const atCapacity=()=>conf.explicitBan?retained>=SPAM_SCORE_LIMITS.maxMessages+conf.threshold:row.samples.length>=100;
    if(atCapacity()&&!row.pending) {
      // A full buffer can contain samples which no longer form a current rate
      // burst. Retire those before admitting another message or draining work.
      row.samples=row.samples.filter(sample=>sample.at>=at-conf.windowMs&&sample.at<=at);
      pruneChannels(row);
      retained=row.samples.length+row.bursts.reduce((total,burst)=>total+burst.messageIds.length,0);
    }
    // Keep room for one pending cohort so a full scored history can roll
    // forward. The proof still contains at most ten complete bursts/1000 IDs.
    if(atCapacity()) {
      capacity('bot_spam_cohort_capacity',guild.id,at);
      if(row.pending||row.samples.filter(sample=>sample.at>=at-conf.windowMs).length<conf.threshold)return {action:'capacity'};
      // A bounded previous drain can leave a complete cohort at capacity. Work
      // through that evidence; the new overflow message is not added to proof.
    } else {
      row.samples.push({id:messageId,at:created});
      if(ID.test(channelId||''))row.channels.set(messageId,channelId);
    }
    if(row.pending)return {action:'pending'};
    if(row.samples.filter(sample=>sample.at>=at-conf.windowMs).length<conf.threshold)return {action:'below_threshold'};
    row.pending=true;
    try {
      let last,signalsProduced=0,scoresProduced=0,drainLimit=conf.explicitBan?SPAM_SCORE_LIMITS.maxBursts:MAX_DRAIN_BURSTS;
      // Messages can arrive while the first database/member lookup awaits. Drain
      // ready disjoint cohorts without requiring another Gateway message, but
      // release the guild lock between bursts and bound this run's work.
      for(let index=0;index<drainLimit;index++) {
      const result=await lock(guild.id,async db=>{
        const [[fresh]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guild.id]);
        const current=settings(fresh);if(!current)return {action:'disabled'};
        drainLimit=current.explicitBan?SPAM_SCORE_LIMITS.maxBursts:MAX_DRAIN_BURSTS;
        if(!accountIsBot&&!current.explicitBan&&(await policyFor(guild.id,db))?.policy?.banUserAttackers!==true)
          return {action:'user_account_bans_disabled'};
        const evaluatedAt=now();
        let candidates=row.samples.filter(sample=>sample.at>=evaluatedAt-current.windowMs&&sample.at<=evaluatedAt);
        if(candidates.length<current.threshold)return {action:'policy_changed'};
        let member;
        try {member=await guild.members.fetch({user:userId,force:true});}
        catch(error){if(error.code===10007)return {action:'membership_changed'};throw error;}
        if(!member||member.id!==userId||member.user?.bot!==accountIsBot||member.joinedTimestamp!==membershipMs||
          member.guild?.id!==guild.id||userId===guild.ownerId||userId===ownId)return {action:'membership_changed'};
        if(current.explicitBan&&!accountIsBot&&!eligibleForSpamEnforcement(member,ownId))return {action:'staff_exempt'};
        const receivedAt=now();
        candidates=candidates.filter(sample=>sample.at>=receivedAt-current.windowMs&&sample.at<=receivedAt);
        if(candidates.length<current.threshold)return {action:'policy_changed'};
        const burst=candidates.slice(0,current.threshold),used=new Set(burst.map(sample=>sample.id));
        // Consume before the first persistence/enforcement await. A failed or
        // uncertain response cannot cause the same messages to be used again.
        row.samples=row.samples.filter(sample=>!used.has(sample.id));
        if(current.explicitBan){
          const scorePolicyKey=[current.threshold,current.windowSeconds,current.scoreThreshold,current.scoreWindowSeconds].join(':');
          if(row.scorePolicyKey!==scorePolicyKey){row.bursts=[];row.scorePolicyKey=scorePolicyKey;}
          row.scoreWindowSeconds=current.scoreWindowSeconds;
          row.bursts.push({messageIds:burst.map(sample=>sample.id)});
          row.bursts=row.bursts.slice(-SPAM_SCORE_LIMITS.maxBursts);
          const scored=evaluateSpamScore(row.bursts,current,receivedAt,membershipMs);
          row.bursts=scored.bursts;pruneChannels(row);
          // Persist current decision evidence before an eligible cohort can
          // authorize an action; a DB failure never falls through to a ban.
          await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
            [guild.id,userId,'message_rate_score_updated',JSON.stringify({messageId:burst.at(-1).id,membershipMs,
              accountType:accountIsBot?'bot':'user',score:scored.score,scoreThreshold:current.scoreThreshold,
              scoreWindowSeconds:current.scoreWindowSeconds,count:scored.count,windowSeconds:current.windowSeconds,
              messageIds:scored.messageIds,reasons:scored.reasons,qualifies:scored.qualifies})]);
          if(!scored.qualifies)return {action:'score_updated',score:scored.score,scoreThreshold:current.scoreThreshold,
            count:scored.count,reasons:scored.reasons};
          const policy=cleanupPolicy(fresh),cleanupPlan=policy?
            cleanupEvidence(row,scored,policy,receivedAt,userId,membershipMs,accountIsBot):null;
          let outcome;
          try {outcome=await ban(guild,{actorId:userId,membershipMs,messageId:burst.at(-1).id,
            messageIds:scored.messageIds,count:scored.count,windowSeconds:current.windowSeconds,bursts:scored.bursts,
            score:scored.score,scoreThreshold:current.scoreThreshold,scoreWindowSeconds:current.scoreWindowSeconds},db);}
          catch(error) {
            log('warn','spam_ban_response_failed',{guildId:guild.id,userId,error:error.message});
            outcome={status:'review',message:'The ban workflow response is uncertain; inspect the action journal.'};
          }
          const status=['applied','review','disabled','blocked'].includes(outcome?.status)?outcome.status:'review';
          return {action:status==='applied'?'ban':`ban_${status}`,count:scored.count,score:scored.score,
            scoreThreshold:current.scoreThreshold,banOutcome:outcome,alertChannelId:fresh.alert_channel_id||null,
            ...(cleanupPlan?{cleanupEvidence:cleanupPlan}:{})};
        }
        const policy=accountIsBot?cleanupPolicy(fresh):null;let cleanupPlan=null;
        if(policy) {
          const scorePolicyKey=['cleanup',policy.threshold,policy.windowSeconds,policy.scoreThreshold,policy.scoreWindowSeconds].join(':');
          if(row.scorePolicyKey!==scorePolicyKey){row.bursts=[];row.scorePolicyKey=scorePolicyKey;}
          row.scoreWindowSeconds=policy.scoreWindowSeconds;
          row.bursts.push({messageIds:burst.map(sample=>sample.id)});
          row.bursts=row.bursts.slice(-SPAM_SCORE_LIMITS.maxBursts);
          const scored=evaluateSpamScore(row.bursts,policy,receivedAt,membershipMs);
          row.bursts=scored.bursts;
          cleanupPlan=cleanupEvidence(row,scored,policy,receivedAt,userId,membershipMs,true);
          await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
            [guild.id,userId,'message_rate_score_updated',JSON.stringify({messageId:burst.at(-1).id,membershipMs,
              accountType:'bot',source:'bot-cleanup-score',score:scored.score,scoreThreshold:policy.scoreThreshold,
              scoreWindowSeconds:policy.scoreWindowSeconds,count:scored.count,windowSeconds:policy.windowSeconds,
              messageIds:scored.messageIds,reasons:scored.reasons,qualifies:scored.qualifies})]);
        } else {row.bursts=[];row.scorePolicyKey=null;}
        pruneChannels(row);
        const event={id:`bot-spam:${burst.at(-1).id}`,guildId:guild.id,actorId:userId,targetId:userId,
          kind:'bot_message_spam',occurredAt:receivedAt,details:{source:'message-rate',membershipMs,
            accountType:accountIsBot?'bot':'user',
            count:burst.length,windowSeconds:current.windowSeconds,messageIds:burst.map(sample=>sample.id)}};
        try {await process(guild,event,db);}
        catch(error) {
          if(!cleanupPlan)throw error;
          log('warn','bot_spam_defense_response_failed',{guildId:guild.id,userId,error:error.message});
          return {action:'defense_signal_review',count:burst.length,eventId:event.id,cleanupEvidence:cleanupPlan};
        }
        return {action:'defense_signal',count:burst.length,eventId:event.id,...(cleanupPlan?{cleanupEvidence:cleanupPlan}:{})};
      },{priority:40});
      // An explicit ban has its own durable action workflow; never also emit an
      // anti-nuke signal or run a second ban cohort from this pending batch.
      if(result.action==='ban'||result.action.startsWith('ban_')){
        await submitCleanup(guild,result,userId);
        // Notification is outside the guild lock and cannot change a durable
        // ban outcome or cause its Discord request to be repeated.
        try {await (services.sendSecurityAlert||sendSecurityAlert)(guild,'spam',
          `Spectrum Security explicit spam-ban result: member ${userId}; score ${result.score}/${result.scoreThreshold}; ${result.count} distinct messages. `+
          `Status: ${result.banOutcome?.status||'review'}. ${String(result.banOutcome?.message||'Inspect the action journal.').slice(0,300)}`,
          {fallbackChannelId:result.alertChannelId});}
        catch(error){log('warn','spam_ban_alert_failed',{guildId:guild.id,userId,error:error.message});}
        return {...result,signalsProduced,scoresProduced};
      }
      await submitCleanup(guild,result,userId);
      if(result.action!=='defense_signal'&&result.action!=='score_updated')return signalsProduced||scoresProduced?{...last,signalsProduced,scoresProduced,stoppedReason:result.action}:result;
      last=result;if(result.action==='defense_signal')signalsProduced++;else scoresProduced++;
      const currentAt=now();
      row.samples=row.samples.filter(sample=>sample.at>=currentAt-RETENTION_MS&&sample.at<=currentAt);
      if(row.samples.length<(last.action==='score_updated'?5:MIN_BURST))break;
      }
      if(signalsProduced+scoresProduced===drainLimit&&row.samples.length>=5)
        capacity('bot_spam_drain_budget',guild.id,now());
      return {...last,signalsProduced,scoresProduced};
    } finally {row.pending=false;}
  }
  return {onBotMessageSecurity,pruneBotSpamCounters,stateSizes:()=>({users:users.size,messages:messages.size}),policyCacheSize:()=>policies.size};
}
const monitor=createBotSpamMonitor();
export const onBotMessageSecurity=monitor.onBotMessageSecurity;
export const pruneBotSpamCounters=monitor.pruneBotSpamCounters;
