import {createHash,randomUUID} from 'node:crypto';
import {PermissionFlagsBits as P} from 'discord.js';
import {BanAuthorizationError,executeJournaledBan} from '../discord/bot-ban.js';
import {eligibleForSpamEnforcement} from './spam-policy.js';
import {redactSecrets} from '../core/secrets.js';
import {evaluateSpamScore} from './spam-score.js';

const ID=/^[1-9]\d{15,21}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const FIELDS=['actorId','membershipMs','messageId','messageIds','count','windowSeconds','bursts','score','scoreThreshold','scoreWindowSeconds'];
const on=value=>value===true||value===1;
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;
const safe=error=>String(redactSecrets(String(error?.message||error))).slice(0,200);
function fail(message,status='blocked'){throw new BanAuthorizationError(message,status);}
function settings(row) {
  if(!row||!on(row.enabled)||!on(row.spam_enabled)||row.spam_action!=='ban')fail('Explicit message-spam bans are not currently enabled','disabled');
  const threshold=Number(row.spam_threshold),windowSeconds=Number(row.spam_window_seconds),
    scoreThreshold=Number(row.spam_score_threshold??100),scoreWindowSeconds=Number(row.spam_score_window_seconds??60);
  if(!Number.isSafeInteger(threshold)||threshold<5||threshold>100||!Number.isSafeInteger(windowSeconds)||windowSeconds<3||windowSeconds>60||
      !Number.isSafeInteger(scoreThreshold)||scoreThreshold<60||scoreThreshold>600||
      !Number.isSafeInteger(scoreWindowSeconds)||scoreWindowSeconds<10||scoreWindowSeconds>120)
    fail('Current message-spam thresholds are invalid');
  return {threshold,windowSeconds,scoreThreshold,scoreWindowSeconds};
}
function messageTime(id) {
  if(typeof id!=='string'||!ID.test(id))fail('Spam evidence requires canonical Discord message IDs');
  const value=BigInt(id);
  if(value>(1n<<64n)-1n||value.toString()!==id)fail('Spam evidence message ID is outside the Discord range');
  return Number((value>>22n)+1420070400000n);
}
function dataArray(input,maximum,copy) {
  if(!Array.isArray(input)||input.length<1||input.length>maximum)fail('Invalid bounded spam evidence array');
  const props=Object.getOwnPropertyDescriptors(input);
  if(Reflect.ownKeys(props).some(key=>typeof key!=='string'||(key!=='length'&&!/^(0|[1-9]\d*)$/.test(key))||!Object.hasOwn(props[key],'value')))
    fail('Message-spam evidence must contain data values');
  const result=[];
  for(let index=0;index<input.length;index++) {
    if(!Object.hasOwn(props,String(index)))fail('Message-spam evidence cannot contain holes');
    result.push(copy(props[index].value));
  }
  return result;
}
function copyEvidence(input) {
  if(!input||typeof input!=='object'||Array.isArray(input)||![Object.prototype,null].includes(Object.getPrototypeOf(input)))fail('Invalid message-spam evidence');
  const props=Object.getOwnPropertyDescriptors(input);
  if(Reflect.ownKeys(props).some(key=>typeof key!=='string'||!FIELDS.includes(key)||!Object.hasOwn(props[key],'value'))||
      FIELDS.some(key=>!Object.hasOwn(props,key)))fail('Invalid message-spam evidence fields');
  if(!ID.test(input.actorId)||!Number.isSafeInteger(input.membershipMs)||input.membershipMs<1||
      !Number.isSafeInteger(input.count)||input.count<1||input.count>1000||
      !Number.isSafeInteger(input.windowSeconds)||input.windowSeconds<3||input.windowSeconds>60||
      !Number.isSafeInteger(input.score)||input.score<0||input.score>600||
      !Number.isSafeInteger(input.scoreThreshold)||input.scoreThreshold<60||input.scoreThreshold>600||
      !Number.isSafeInteger(input.scoreWindowSeconds)||input.scoreWindowSeconds<10||input.scoreWindowSeconds>120)
    fail('Invalid message-spam membership or cohort');
  const ids=dataArray(input.messageIds,1000,id=>{messageTime(id);return id;});
  if(ids.length!==input.count)fail('Message-spam count must equal its distinct evidence');
  if(new Set(ids).size!==ids.length||!ids.includes(input.messageId))fail('Message-spam evidence must be distinct and include the triggering message');
  const bursts=dataArray(input.bursts,10,burst=>{
    if(!burst||typeof burst!=='object'||Array.isArray(burst)||![Object.prototype,null].includes(Object.getPrototypeOf(burst)))fail('Invalid spam score burst');
    const props=Object.getOwnPropertyDescriptors(burst);
    if(Reflect.ownKeys(props).length!==1||!Object.hasOwn(props,'messageIds')||!Object.hasOwn(props.messageIds,'value'))fail('Invalid spam score burst fields');
    return {messageIds:dataArray(props.messageIds.value,100,id=>{messageTime(id);return id;})};
  });
  const flat=bursts.flatMap(burst=>burst.messageIds);
  if(flat.length!==ids.length||new Set(flat).size!==flat.length||flat.some(id=>!ids.includes(id)))fail('Spam score bursts must exactly match distinct evidence');
  return {actorId:input.actorId,membershipMs:input.membershipMs,messageId:input.messageId,messageIds:ids,
    count:input.count,windowSeconds:input.windowSeconds,bursts,score:input.score,
    scoreThreshold:input.scoreThreshold,scoreWindowSeconds:input.scoreWindowSeconds};
}
function checkFresh(evidence,current,at) {
  if(!Number.isSafeInteger(at)||at<1||evidence.membershipMs>at)fail('Current message-spam clock or membership is invalid');
  if(evidence.windowSeconds!==current.windowSeconds||evidence.scoreThreshold!==current.scoreThreshold||
      evidence.scoreWindowSeconds!==current.scoreWindowSeconds)
    fail('Message-spam score policy changed; fresh evidence is required','disabled');
  let result;
  try {result=evaluateSpamScore(evidence.bursts,current,at,evidence.membershipMs);}
  catch {fail('Message-spam evidence is stale, malformed, future-dated or belongs to an older membership','disabled');}
  if(!result.qualifies||!result.messageIds.includes(evidence.messageId))fail('Current decayed spam score does not meet the configured ban threshold','disabled');
  return result;
}
const fingerprint=evidence=>createHash('sha256').update(JSON.stringify({actorId:evidence.actorId,membershipMs:evidence.membershipMs,
  messageIds:[...evidence.messageIds].sort(),bursts:evidence.bursts.map(burst=>[...burst.messageIds].sort()).sort((a,b)=>a[0].localeCompare(b[0])),
  count:evidence.count,windowSeconds:evidence.windowSeconds,scoreThreshold:evidence.scoreThreshold,scoreWindowSeconds:evidence.scoreWindowSeconds})).digest('hex');

async function authorize(guild,incident,db,evidence,services) {
  const fresh=await guild.fetch();
  if(!fresh||fresh.id!==guild.id)fail('Fresh spam-ban guild identity is unavailable');
  const ownId=fresh.client?.user?.id;
  if(!ID.test(fresh.ownerId||'')||!ID.test(ownId||''))fail('Current owner and Spectrum Security identities are unavailable');
  if(evidence.actorId===fresh.ownerId||evidence.actorId===ownId)fail('The server owner and Spectrum Security cannot be message-spam banned');
  const [[before]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guild.id]);
  checkFresh(evidence,settings(before),(services.now||Date.now)());
  await fresh.roles.fetch();
  const me=await fresh.members.fetchMe({force:true});
  if(!me?.permissions?.has(P.BanMembers)||me.id!==ownId||me.id===evidence.actorId)fail('Bot needs Ban Members and a confirmed Spectrum Security identity');
  const member=await fresh.members.fetch({user:evidence.actorId,force:true});
  if(!member||member.id!==evidence.actorId||member.guild?.id!==fresh.id||typeof member.user?.bot!=='boolean'||member.joinedTimestamp!==evidence.membershipMs)
    fail('The current membership does not match the received message-spam evidence');
  // Official bot accounts cannot use the staff exemption to bypass an explicit
  // owner-selected spam ban; ordinary staff retain the existing exemption.
  if(!member.user.bot&&!eligibleForSpamEnforcement(member,ownId))fail('Current human staff is exempt from automatic message-spam bans');
  if(!member.bannable||!member.roles?.highest||!me.roles?.highest||
      typeof member.roles.highest.comparePositionTo!=='function'||member.roles.highest.comparePositionTo(me.roles.highest)>=0)
    fail('The message spammer is not bannable below Spectrum Security');
  const [[current]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guild.id]);
  const spamScore=checkFresh(evidence,settings(current),(services.now||Date.now)());
  if(incident) {
    const [[row]]=await db.execute('SELECT * FROM defense_incidents WHERE guild_id=? AND id=?',[guild.id,incident.id]);
    const saved=row&&parse(row.evidence);
    if(!row||row.id!==incident.id||row.guild_id!==guild.id||row.actor_id!==evidence.actorId||row.rule_id!=='spam.message-rate'||
        row.mode!=='enforce'||row.status!=='open'||saved?.format!=='sentinel-spam-ban-evidence'||saved.membershipMs!==evidence.membershipMs||
        saved.evidenceHash!==fingerprint(evidence))fail('The durable spam incident does not corroborate this exact cohort');
  }
  return {fresh,member,targetIsBot:member.user.bot,spamScore};
}

/** Caller holds the shared guild lock and supplies metadata captured by the
 * Gateway monitor. Explicit spam_action=ban is the authority for both bots and
 * ordinary nonstaff accounts; defense modes and ban_users do not authorize or
 * disable this separate owner-selected response. */
export async function banMessageSpammer(guild,input,db,services={}) {
  let incident,evidence;
  try {
    if(!guild||!ID.test(guild.id)||typeof guild.fetch!=='function')fail('Invalid message-spam guild');
    evidence=copyEvidence(input);
    const scope=`spam.message-rate:${evidence.actorId}:${evidence.membershipMs}`,hash=fingerprint(evidence);
    const authorization=await authorize(guild,null,db,evidence,services);
    const [[old]]=await db.execute(`SELECT * FROM defense_incidents WHERE guild_id=? AND scope_key=?
      ORDER BY created_ms DESC,id DESC LIMIT 1`,[guild.id,scope]);
    let createNew=!old;
    if(old) {
      const saved=parse(old.evidence);
      if(!UUID.test(old.id)||old.guild_id!==guild.id||old.actor_id!==evidence.actorId||old.rule_id!=='spam.message-rate'||old.mode!=='enforce'||
          saved?.format!=='sentinel-spam-ban-evidence'||saved.membershipMs!==evidence.membershipMs)
        return {status:'review',message:'An existing spam-ban incident has different or uncertain evidence; no new automatic ban will be attempted.',incidentId:old.id};
      if(saved.evidenceHash!==hash) {
        const [[prior]]=await db.execute('SELECT * FROM defense_bot_actions WHERE guild_id=? AND incident_id=? LIMIT 1',[guild.id,old.id]);
        if(prior)return {status:'review',message:'A prior spam-ban intent exists for this membership; no new automatic request will be attempted.',incidentId:old.id};
        const at=(services.now||Date.now)(),created=Number(old.created_ms);
        if(!Number.isSafeInteger(created)||created<1||at-created<5000)
          return {status:'review',message:'A preflight-only spam incident is cooling down; new qualifying evidence is required after five seconds.',incidentId:old.id};
        const [[budget]]=await db.execute(`SELECT COUNT(*) AS guild_count,
          COALESCE(SUM(actor_id=? AND JSON_UNQUOTE(JSON_EXTRACT(evidence,'$.membershipMs'))=?),0) AS actor_count
          FROM defense_incidents WHERE guild_id=? AND rule_id='spam.message-rate' AND created_ms>?`,
          [evidence.actorId,String(evidence.membershipMs),guild.id,at-60_000]);
        const guildCount=Number(budget?.guild_count),actorCount=Number(budget?.actor_count);
        if(!Number.isSafeInteger(guildCount)||!Number.isSafeInteger(actorCount)||guildCount<0||actorCount<0||guildCount>=12||actorCount>=3)
          return {status:'review',message:'The fresh-evidence spam response budget is exhausted; owner review is required.',incidentId:old.id};
        createNew=true;
      } else {
        if(old.status!=='open')return {status:'review',message:'This spam incident was already reviewed; fresh evidence is required.',incidentId:old.id};
        incident={id:old.id,guildId:guild.id,actorId:evidence.actorId,kind:'spam',ruleId:'spam.message-rate',mode:'enforce'};
      }
    }
    if(createNew) {
      const at=(services.now||Date.now)(),id=randomUUID();
      const saved={format:'sentinel-spam-ban-evidence',version:2,guildId:guild.id,actorId:evidence.actorId,membershipMs:evidence.membershipMs,
        ruleId:'spam.message-rate',kind:'spam',mode:'enforce',score:authorization.spamScore.score,count:evidence.count,windowSeconds:evidence.windowSeconds,
        scoreThreshold:evidence.scoreThreshold,scoreWindowSeconds:evidence.scoreWindowSeconds,bursts:evidence.bursts,
        messageIds:evidence.messageIds,eventIds:evidence.messageIds.map(value=>`message:${value}`),evidenceHash:hash,createdAt:at,
        ...(old?{previousIncidentId:old.id}:{}),
        reasons:[...authorization.spamScore.reasons,'The owner-selected message-spam ban action applies independently of anti-nuke mode']};
      await db.beginTransaction();
      try {
        await db.execute(`INSERT INTO defense_incidents
          (id,guild_id,rule_id,actor_id,scope_key,mode,evidence,created_ms) VALUES (?,?,?,?,?,'enforce',?,?)`,
          [id,guild.id,'spam.message-rate',evidence.actorId,scope,JSON.stringify(saved),at]);
        await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
          [guild.id,evidence.actorId,'message_rate_ban_detected',JSON.stringify({incidentId:id,messageId:evidence.messageId,
            membershipMs:evidence.membershipMs,count:evidence.count,windowSeconds:evidence.windowSeconds,
            score:authorization.spamScore.score,scoreThreshold:evidence.scoreThreshold,scoreWindowSeconds:evidence.scoreWindowSeconds,evidenceHash:hash})]);
        await db.commit();
      } catch(error) {await db.rollback();throw error;}
      incident={id,guildId:guild.id,actorId:evidence.actorId,kind:'spam',ruleId:'spam.message-rate',mode:'enforce'};
    }
    const result=await executeJournaledBan(guild,incident,db,
      (currentGuild,currentIncident,currentDb,currentServices)=>authorize(currentGuild,currentIncident,currentDb,evidence,currentServices),services);
    return {...result,incidentId:incident.id};
  } catch(error) {
    const message=safe(error),status=error instanceof BanAuthorizationError?error.status:'review';let refusalRecorded=false;
    if(evidence&&ID.test(guild?.id||'')) {
      try {
        await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
          [guild.id,evidence.actorId,'message_rate_ban_needs_review',JSON.stringify({incidentId:incident?.id||null,status,
            messageId:evidence.messageId,membershipMs:evidence.membershipMs,count:evidence.count,windowSeconds:evidence.windowSeconds,error:message})]);
        refusalRecorded=true;
      } catch { /* Persistence failure cannot authorize a Discord ban. */ }
    }
    return {status,message:`Message-spam ban needs review: ${message}. No automatic retry.`,refusalRecorded,
      ...(incident?{incidentId:incident.id}:{})};
  }
}
