import {PermissionFlagsBits as P} from 'discord.js';
import {redactSecrets} from '../core/secrets.js';

const ID=/^[1-9]\d{15,21}$/;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const validId=value=>typeof value==='string'&&ID.test(value);
const safe=(value,limit=150)=>String(redactSecrets(String(value))).replace(/[\r\n\x00-\x1f]/g,' ').slice(0,limit);
const parse=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;
const yes=value=>value===true?'YES':value===false?'NO':'unavailable';
function positiveTime(value) {
  if(!['string','number'].includes(typeof value))return null;
  const number=Number(value);return Number.isSafeInteger(number)&&number>0?number:null;
}

/** Read-only evidence and current readiness. Current readiness is never proof
 * an earlier ban was attempted or applied, and this helper never rearms it. */
export async function inspectAttackerBan(guild,incident,db) {
  const guildId=incident?.guild_id??incident?.guildId,actorId=incident?.actor_id??incident?.actorId;
  if(!validId(guild?.id)||guildId!==guild.id||!UUID.test(incident?.id||'')||
      (incident.guild_id!==undefined&&incident.guildId!==undefined&&incident.guild_id!==incident.guildId)||
      (incident.actor_id!==undefined&&incident.actorId!==undefined&&incident.actor_id!==incident.actorId))
    return 'Ban diagnostics unavailable: incident/server identity does not match.';
  if(actorId===null||actorId===undefined)
    return 'Guild/cohort findings do not identify an account to ban.';
  if(!validId(actorId))return 'Ban diagnostics unavailable: incident actor identity is invalid.';

  const lines=[];
  const createdAt=positiveTime(incident.created_ms??incident.createdAt),cutoff=createdAt===null?null:Math.max(0,createdAt-5000);
  try {
    const [rows]=await db.execute(`SELECT guild_id,actor_id,event_type,details,UNIX_TIMESTAMP(created_at)*1000 AS created_ms
      FROM security_events WHERE guild_id=? AND actor_id=? AND event_type='attacking_bot_ban_needs_review'
      AND JSON_UNQUOTE(JSON_EXTRACT(details,'$.incidentId'))=?${cutoff===null?'':' AND created_at>=FROM_UNIXTIME(?)'}
      ORDER BY id DESC LIMIT 3`,[guildId,actorId,incident.id,...(cutoff===null?[]:[cutoff/1000])]);
    const errors=[];
    for(const row of rows.slice(0,3)) {
      if(row.guild_id!==guildId||row.actor_id!==actorId||row.event_type!=='attacking_bot_ban_needs_review')continue;
      if(cutoff!==null&&(positiveTime(row.created_ms)===null||Number(row.created_ms)<cutoff))continue;
      const details=parse(row.details);
      if(details?.incidentId===incident.id&&typeof details.error==='string'&&details.error.length)
        errors.push(safe(details.error,130));
    }
    const unique=[...new Set(errors)];
    lines.push(unique.length?`Last recorded ban refusal${unique.length>1?'s':''}: ${unique.join(' | ')}`:
      'No recorded ban refusal found for this incident.');
  } catch(error) {
    lines.push(`Previous ban-refusal lookup unavailable: ${safe(error?.message||error,100)}`);
  }

  lines.push('Current readiness below does not confirm a prior ban.');
  try {
    if(typeof guild.fetch!=='function')throw new Error('Fresh server lookup is unavailable');
    const fresh=await guild.fetch();
    if(!fresh||fresh.id!==guildId||!validId(fresh.client?.user?.id))throw new Error('Fresh server identity is unavailable');
    await fresh.roles.fetch();
    const me=await fresh.members.fetchMe({force:true});
    if(!me||me.id!==fresh.client.user.id)throw new Error('Current Spectrum Security identity is unavailable');
    const canBan=typeof me.permissions?.has==='function'?me.permissions.has(P.BanMembers):undefined;
    lines.push(`Ban Members: ${yes(canBan)}.`);
    if(actorId===fresh.ownerId)lines.push('Account is the server owner: YES (excluded from automatic bans).');
    if(actorId===fresh.client.user.id)lines.push('Account is Spectrum Security itself: YES (excluded from automatic bans).');
    let member;
    try {member=await fresh.members.fetch({user:actorId,force:true});}
    catch(error) {
      if(error?.code===10007) {
        lines.push('Account is not a current member; it may have left, been kicked or been banned. Check the ban journal/list.');
        return lines.join('\n').slice(0,1000);
      }
      throw error;
    }
    if(!member||member.id!==actorId||member.guild?.id!==guildId)throw new Error('Current attacker identity is unavailable');
    const accountType=member.user?.bot===true?'bot':member.user?.bot===false?'user':'unavailable';
    const highest=member.roles?.highest,ownHighest=me.roles?.highest;
    const comparison=highest&&ownHighest&&typeof highest.comparePositionTo==='function'?highest.comparePositionTo(ownHighest):null;
    const below=typeof comparison==='number'&&Number.isFinite(comparison)?comparison<0:undefined;
    lines.push(`Account is currently a member. Account type: ${accountType}. Spectrum Security role above account: ${yes(below)}. SDK bannable: ${yes(member.bannable)}.`);
  } catch(error) {
    lines.push(`Current ban readiness unavailable: ${safe(error?.message||error,120)}`);
  }
  return lines.join('\n').slice(0,1000);
}
