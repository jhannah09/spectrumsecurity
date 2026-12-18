import { PermissionFlagsBits } from 'discord.js';
import { getPool } from '../db.js';
import { withGuildLock } from '../defense-lock.js';
import { JoinCohort } from './join-cohort.js';
import { isActiveRaid, limitLockdownSeconds, parseIncidentExpiry, shouldTriggerRaid } from './raid-policy.js';
import { log } from '../logger.js';
import { sendSecurityAlert } from '../alerts/dispatcher.js';

export async function getRaidState(guildId,db=getPool()) {
  const [[state]]=await db.execute('SELECT * FROM raid_states WHERE guild_id=?',[guildId]);
  return state||null;
}
export async function activeRaid(guildId,now=Date.now(),db=getPool()) {
  return isActiveRaid(await getRaidState(guildId,db),now);
}
async function readConfig(guildId,db) {
  const [[config]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guildId]);
  return config||null;
}
async function journal(db,guildId,actorId,type,details) {
  await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
    [guildId,actorId,type,JSON.stringify(details)]);
}
async function alert(guild,conf,content) {
  await sendSecurityAlert(guild,'raid',content,{fallbackChannelId:conf?.alert_channel_id});
}
async function writeInitialState(db,guild,details) {
  await db.beginTransaction();
  try {
    await db.execute(`INSERT INTO raid_states
      (guild_id,status,expires_ms,pause_owned,expected_invites_until_ms,reason,triggered_by,updated_ms)
      VALUES (?,?,?,0,NULL,?,?,?) ON DUPLICATE KEY UPDATE status=VALUES(status),expires_ms=VALUES(expires_ms),
      pause_owned=0,expected_invites_until_ms=NULL,reason=VALUES(reason),triggered_by=VALUES(triggered_by),updated_ms=VALUES(updated_ms)`,
      [guild.id,details.status,details.until,details.reason,details.actorId,details.now]);
    await journal(db,guild.id,details.actorId,details.status==='observed'?'raid_observed':'raid_planned',details);
    await db.commit();
  } catch(error) {await db.rollback();throw error;}
}

/** Shared-lock lifecycle; supplied db means the caller already holds that lock. */
export async function activateRaid(guild,options={},services={}) {
  const {reason='join_burst',actorId=null,durationSeconds=300,db,observe=false,automatic=false}=options;
  const run=async connection=>{
    const now=(services.now||Date.now)();
    const conf=await readConfig(guild.id,connection);
    if(automatic && (!conf?.enabled || !conf.raid_enabled)) return {kind:'disabled',message:'Automatic raid response is disabled.'};
    if(automatic) {
      const signal=(options.cohortSnapshot||(()=>({joins:0,youngJoins:0})))(conf,now);
      if(signal.capacityExceeded || !shouldTriggerRaid({...signal,joinThreshold:Number(conf.raid_join_threshold),youngThreshold:Number(conf.raid_young_threshold)}))
        return {kind:'below_threshold',message:'Current distinct cohort no longer meets current policy.'};
    }
    const old=await getRaidState(guild.id,connection);
    if(isActiveRaid(old,now)) return {kind:'already',state:old,expiresAt:Number(old.expires_ms)};
    const observing=automatic ? conf.raid_mode!=='enforce' : observe;
    if(observing && old?.status==='observed' && Number(old.expires_ms)>now)
      return {kind:'already_observed',state:old,expiresAt:Number(old.expires_ms)};
    const seconds=limitLockdownSeconds(automatic?conf.raid_duration_seconds:durationSeconds);
    const until=now+seconds*1000;
    const safeReason=String(reason).slice(0,100);
    // Commit a local hold and response journal before any remote mutation. A
    // crash or DB outage after a PUT therefore leaves a durable planned hold.
    await writeInitialState(connection,guild,{status:observing?'observed':'planned',until,reason:safeReason,actorId,now});
    if(observing) {
      const message='Observe mode recorded a distinct join cohort. Invites and verification grants were not changed.';
      await (services.alert||alert)(guild,conf,`🛡️ **Spectrum Security raid observation** — ${safeReason}. ${message}`);
      return {kind:'observed',expiresAt:until,message,pauseOwned:false};
    }
    let status='degraded',pauseOwned=false,expected=null;
    let message='Verification is held locally; invite pause requires owner review.';
    try {
      const me=await guild.members.fetchMe({force:true});
      if(!me.permissions.has(PermissionFlagsBits.ManageGuild)) {
        message='Verification is held. Missing Manage Server permission prevented the invite pause.';
      } else {
        const details=await guild.client.rest.get(`/guilds/${guild.id}`);
        const current=parseIncidentExpiry(details?.incidents_data?.invites_disabled_until);
        if(current && current>now) {
          status='active';expected=current;
          message='Verification is held. An existing external invite pause was preserved unchanged.';
        } else {
          const response=await guild.client.rest.put(`/guilds/${guild.id}/incident-actions`,{
            body:{invites_disabled_until:new Date(until).toISOString()}
          });
          expected=parseIncidentExpiry(response?.invites_disabled_until);
          if(expected===until) {
            status='active';pauseOwned=true;
            message='Verification is held and Spectrum Security paused invites. The remote pause expires on Discord.';
          } else message='Verification is held. Invite-pause outcome is uncertain; review Discord server safety settings.';
        }
      }
    } catch(error) {
      (services.log||log)('warn','raid_invite_pause_failed',{guildId:guild.id,error:error.message});
      message='Verification is held. The invite-pause request failed or was uncertain; review Discord server safety settings.';
    }
    await connection.execute(`UPDATE raid_states SET status=?,pause_owned=?,expected_invites_until_ms=?,updated_ms=? WHERE guild_id=?`,
      [status,pauseOwned?1:0,expected,(services.now||Date.now)(),guild.id]);
    await journal(connection,guild.id,actorId,'raid_response',{status,pauseOwned,expectedInvitesUntil:expected,reason:safeReason});
    await (services.alert||alert)(guild,conf,`🛡️ **Spectrum Security raid response** — ${safeReason}. State: **${status}**. ${message}\nUse /security raid-status to review.`);
    return {kind:status,expiresAt:until,message,pauseOwned};
  };
  return db ? run(db) : (services.withGuildLock||withGuildLock)(guild.id,run,{priority:80});
}

export async function stopRaid(guild,{actorId=null,reason='manual',db}={},services={}) {
  const run=async connection=>{
    const current=await getRaidState(guild.id,connection);
    if(!current || current.status==='ended') return {kind:'not_active',message:'No active Spectrum Security raid state.'};
    // Discord has no compare-and-swap. Even a matching GET cannot authorize a
    // safe later clear, so stopping a raid ends only the local hold.
    await connection.beginTransaction();
    try {
      await connection.execute(`UPDATE raid_states SET status='ended',updated_ms=? WHERE guild_id=?`,[(services.now||Date.now)(),guild.id]);
      await journal(connection,guild.id,actorId,'raid_stopped',{reason:String(reason).slice(0,100),remotePauseLeftUnchanged:true});
      await connection.commit();
    } catch(error) {await connection.rollback();throw error;}
    return {kind:'ended',message:'Local raid hold ended. Any Discord invite pause was left unchanged; let it expire or clear it manually in Discord server safety settings.'};
  };
  return db ? run(db) : (services.withGuildLock||withGuildLock)(guild.id,run,{priority:80});
}

export function createRaidMonitor({cohorts=new JoinCohort(),activate=activateRaid,now=Date.now,log:logger=log,maxCooldowns=10_000}={}) {
  if(!Number.isSafeInteger(maxCooldowns)||maxCooldowns<1) throw new RangeError('Invalid raid cooldown limit');
  const cooldown=new Map();
  const capacityNotices=new Map();
  const capacity=(event,guildId,at)=>{
    if((capacityNotices.get(event)||0)>at) return;
    capacityNotices.set(event,at+60_000);logger('warn',event,{guildId});
  };
  const purge=(at=now())=>{
    cohorts.prune(at);
    for(const [id,state] of cooldown) if(state.until<=at) cooldown.delete(id);
    for(const [event,until] of capacityNotices) if(until<=at) capacityNotices.delete(event);
  };
  const onSignal=async (member,conf)=>{
    if(!conf?.enabled || !conf.raid_enabled) return;
    const at=now();
    const signal=cohorts.record(member,Number(conf.raid_window_seconds),Number(conf.raid_young_age_days),at);
    if(signal.invalid || signal.duplicate) return;
    if(signal.capacityExceeded) {capacity('raid_counter_capacity',member.guild.id,at);return;}
    if(!shouldTriggerRaid({...signal,joinThreshold:Number(conf.raid_join_threshold),youngThreshold:Number(conf.raid_young_threshold)})) return;
    const mode=conf.raid_mode==='enforce'?'enforce':'observe';
    const previous=cooldown.get(member.guild.id);
    if(previous?.mode===mode && previous.until>at) return;
    if(!cooldown.has(member.guild.id) && cooldown.size>=maxCooldowns) purge(at);
    if(!cooldown.has(member.guild.id) && cooldown.size>=maxCooldowns) {
      capacity('raid_cooldown_capacity',member.guild.id,at);return;
    }
    cooldown.set(member.guild.id,{until:at+15_000,mode});
    try {
      const result=await activate(member.guild,{reason:`join_burst_${signal.joins}_young_${signal.youngJoins}`,
        automatic:true,observe:conf.raid_mode!=='enforce',durationSeconds:Number(conf.raid_duration_seconds),
        cohortSnapshot:(fresh,evaluatedAt)=>cohorts.snapshot(member.guild.id,Number(fresh.raid_window_seconds),evaluatedAt,Number(fresh.raid_young_age_days))});
      if(Number.isFinite(result?.expiresAt)) cooldown.set(member.guild.id,{until:result.expiresAt,mode});
      if(!['already','already_observed','below_threshold','disabled'].includes(result?.kind))
        logger('warn','raid_detected',{guildId:member.guild.id,...signal,result:result?.kind});
      return result;
    } catch(error) {cooldown.set(member.guild.id,{until:at+15_000,mode});throw error;}
  };
  return {onMemberRaidSignal:onSignal,purgeRaidCounters:purge};
}
const monitor=createRaidMonitor();
export const onMemberRaidSignal=monitor.onMemberRaidSignal;
export const purgeRaidCounters=monitor.purgeRaidCounters;
export async function expireRaidStates(db=getPool(),now=Date.now()) {
  // Preserve pause fingerprints for inspection; never modify Discord at expiry.
  const [result]=await db.execute(`UPDATE raid_states SET status='ended',updated_ms=?
    WHERE status<>'ended' AND expires_ms<=?`,[now,now]);
  return result.affectedRows;
}
