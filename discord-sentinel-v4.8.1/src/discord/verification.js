import {ActionRowBuilder,ButtonBuilder,ButtonStyle,MessageFlags} from 'discord.js';
import {guildConfig,auditEvent} from '../db.js';
import {loadConfig} from '../config.js';
import {verificationEnabled} from '../feature-flags.js';
import {isAccountOldEnough,shortenError} from '../core/policy.js';
import {beginWebChallenge,markVerified,markGrantFailure,pendingGrants} from '../verification-store.js';
import {log} from '../logger.js';
import {withGuildLock} from '../defense-lock.js';
import {activeRaid} from '../security/raid.js';
import {verificationHold} from '../defense-store.js';
import {sendSecurityAlert} from '../alerts/dispatcher.js';
import {isQuarantined} from '../verification-store.js';
import {validateGateRoles,memberHasQuarantineRole,assertSafeChannelRoleOverwrites} from './membership-policy.js';
export {validateGateRoles} from './membership-policy.js';

/** Rollback must not turn a compromised gate role into a fresh privilege grant.
 * Unverified is restored only with current guild and channel permission proof. */
async function compensateUnverified(guild,member,roleId,{restoreWhenSafe=false,removeIfUnknown=false}={}) {
  const roles=await guild.roles.fetch(),role=roles.get(roleId);
  if(!role) return;
  let safe=role.id!==guild.id && role.id===roleId && role.editable===true && !role.managed &&
    (!role.guild?.id || role.guild.id===guild.id) && role.permissions?.bitfield===0n;
  if(safe) {
    try {await assertSafeChannelRoleOverwrites(guild,[roleId]);}
    catch {safe=false;}
  }
  if(safe) {
    if(restoreWhenSafe && !member.roles.cache.has(roleId))
      await member.roles.add(role,'Spectrum Security: roll back incomplete verification');
    return;
  }
  if(member.roles.cache.has(roleId)||removeIfUnknown) {
    if(role.id===guild.id||role.managed||role.editable!==true) throw new Error('Unsafe Unverified role requires owner removal');
    await member.roles.remove(roleId,'Spectrum Security: remove unsafe verification gate role');
  }
}

export function verificationPanel() {
  return {content:'**🔐 Verification required**\nClick below to verify using **Discord login + Cloudflare Turnstile**. You will receive a private, short-lived verification link.',
    components:[new ActionRowBuilder().addComponents(
      new ButtonBuilder().setCustomId('gate:start').setLabel('Verify my account').setStyle(ButtonStyle.Primary))]};
}
export async function startChallenge(interaction,services={}) {
  await interaction.deferReply({flags:MessageFlags.Ephemeral});
  if (!interaction.guild) return interaction.editReply('Verification is only available in a server.');
  return (services.withGuildLock||withGuildLock)(interaction.guildId,async db=>{
  const [[conf]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[interaction.guildId]);
  if (!conf?.enabled) return interaction.editReply('Join Gate is not enabled on this server.');
  if(!services.verificationHold&&await activeRaid(interaction.guildId,Date.now(),db))
    return interaction.editReply('This server has paused new entries during a raid. Check back when moderators reopen access.');
  if (await (services.verificationHold||verificationHold)(interaction.guildId,db)) return interaction.editReply('Verification is paused while staff review a security incident. Try again after staff release the hold.');
  if (await (services.isQuarantined||isQuarantined)(interaction.guildId,interaction.user.id,db))
    return interaction.editReply('Your account is quarantined. Contact the server owner before attempting verification.');
  const member=await interaction.guild.members.fetch({user:interaction.user.id,force:true});
  const membershipMs=member.joinedTimestamp;
  if(!Number.isSafeInteger(membershipMs)) throw new Error('Current membership could not be verified');
  if(memberHasQuarantineRole(member,conf)) return interaction.editReply('Your account has the Quarantined role. Contact the server owner before attempting verification.');
  const roles=await interaction.guild.roles.fetch();
  const unverified=roles.get(conf.unverified_role_id), verified=roles.get(conf.verified_role_id);
  validateGateRoles(interaction.guild,unverified,verified,{quarantineRoleId:conf.quarantine_role_id});
  await assertSafeChannelRoleOverwrites(interaction.guild,[unverified.id,verified.id,conf.quarantine_role_id]);
  if (member.roles.cache.has(conf.verified_role_id)) return interaction.editReply('✅ Already verified.');
  if (!isAccountOldEnough(interaction.user.createdTimestamp,conf.min_account_age_days))
    return interaction.editReply(`Your Discord account must be at least ${conf.min_account_age_days} day(s) old.`);
  let attemptedUnverified=false;
  try {
    if (!member.roles.cache.has(conf.unverified_role_id)) {
      attemptedUnverified=true;
      await member.roles.add(unverified,'Spectrum Security: start verification');
    }
    const live=await interaction.guild.members.fetch({user:interaction.user.id,force:true});
    if(live.joinedTimestamp!==membershipMs) throw new Error('Membership changed while starting verification');
    if(memberHasQuarantineRole(live,conf) || await (services.isQuarantined||isQuarantined)(interaction.guildId,interaction.user.id,db))
      throw new Error('Member was quarantined while starting verification');
    const liveRoles=await interaction.guild.roles.fetch();
    validateGateRoles(interaction.guild,liveRoles.get(conf.unverified_role_id),liveRoles.get(conf.verified_role_id),
      {quarantineRoleId:conf.quarantine_role_id});
    await assertSafeChannelRoleOverwrites(interaction.guild,[conf.unverified_role_id,conf.verified_role_id,conf.quarantine_role_id]);
  } catch(error) {
    let live=member,fresh=false;
    try {live=await interaction.guild.members.fetch({user:interaction.user.id,force:true});fresh=true;}
    catch(lookupError) {log('error','start_gate_cleanup_lookup_failed',{guildId:interaction.guildId,userId:interaction.user.id,error:shortenError(lookupError)});}
    try {await compensateUnverified(interaction.guild,live,conf.unverified_role_id,{removeIfUnknown:attemptedUnverified&&!fresh});}
    catch(cleanupError) {log('error','start_gate_cleanup_failed',{guildId:interaction.guildId,userId:interaction.user.id,error:shortenError(cleanupError)});}
    throw error;
  }
  const result=await (services.beginWebChallenge||beginWebChallenge)(conf,interaction.guildId,interaction.user.id,membershipMs);
  if (result.kind!=='created') {
    const messages={cooldown:`Try again in ${result.seconds||30}s. Your previous verification link is still valid.`,
      granting:'Your verification passed. Role assignment is being processed.',verified:'✅ Already verified.',
      locked:'Too many unsuccessful attempts. Retry after the 15-minute lockout.',
      validating:'A verification attempt is being checked. Please retry shortly.'};
    return interaction.editReply(messages[result.kind]||'Verification currently unavailable.');
  }
  const url=`${loadConfig().publicBaseUrl}/auth/discord?ticket=${encodeURIComponent(result.ticket)}`;
  return interaction.editReply({content:`This one-time link expires in ${conf.captcha_timeout_seconds} seconds. Sign in to Discord and complete Cloudflare verification. Never share your link.`,
    components:[new ActionRowBuilder().addComponents(
      new ButtonBuilder().setStyle(ButtonStyle.Link).setLabel('Continue to verification').setURL(url))]});
  });
}
export async function grantVerifiedRoles(guild,userId,_conf,sid,services={}) {
  const lock=services.withGuildLock||withGuildLock;
  const held=services.verificationHold||verificationHold;
  const verifiedStore=services.markVerified||markVerified;
  const audit=services.auditEvent||auditEvent;
  const quarantined=services.isQuarantined||isQuarantined;
  return lock(guild.id,async db=>{
    let latestSession;
    const readSession=async()=>{
      const [[row]]=await db.execute(`SELECT s.*,g.enabled,g.unverified_role_id,g.verified_role_id,g.min_account_age_days,g.quarantine_role_id
        FROM captcha_sessions s JOIN guild_security g ON g.guild_id=s.guild_id
        WHERE s.guild_id=? AND s.user_id=? AND s.session_id=? AND s.status='granting'`,[guild.id,userId,sid]);
      if (!row?.enabled) throw new Error('Verification session is no longer active');
      latestSession=row;
      if (await held(guild.id,db)||(!services.verificationHold&&await activeRaid(guild.id,Date.now(),db))) throw new Error('Verification held for security review');
      if (await quarantined(guild.id,userId,db)) throw new Error('Member is quarantined; verification is blocked until owner release');
      return {...row};
    };
    const session=await readSession();
    const member=await guild.members.fetch({user:userId,force:true});
    if(memberHasQuarantineRole(member,session)) throw new Error('Member has the Quarantined role; verification is blocked until owner release');
    if (!Number.isSafeInteger(member.joinedTimestamp) || session.membership_ms===null ||
        Number(session.membership_ms)!==member.joinedTimestamp) throw new Error('Membership changed; request a new verification');
    if (!isAccountOldEnough(member.user.createdTimestamp,session.min_account_age_days))
      throw new Error('Account does not satisfy current minimum age');
    const roles=await guild.roles.fetch();
    const verified=roles.get(session.verified_role_id),unverified=roles.get(session.unverified_role_id);
    validateGateRoles(guild,unverified,verified,{quarantineRoleId:session.quarantine_role_id});
    await assertSafeChannelRoleOverwrites(guild,[unverified.id,verified.id,session.quarantine_role_id]);
    let added=false, removed=false;
    try {
      if (!member.roles.cache.has(verified.id)) {added=true;await member.roles.add(verified,'Spectrum Security Turnstile verified');}
      if (member.roles.cache.has(unverified.id)) {removed=true;await member.roles.remove(unverified,'Spectrum Security Turnstile verified');}
      const current=await readSession();
      const live=await guild.members.fetch({user:userId,force:true});
      if(memberHasQuarantineRole(live,current)) throw new Error('Member was quarantined during verification');
      if(current.verified_role_id!==session.verified_role_id || current.unverified_role_id!==session.unverified_role_id ||
          current.quarantine_role_id!==session.quarantine_role_id) throw new Error('Verification role configuration changed during the grant');
      if (Number(current.membership_ms)!==live.joinedTimestamp || live.joinedTimestamp!==member.joinedTimestamp)
        throw new Error('Membership changed during verification');
      const liveRoles=await guild.roles.fetch();
      validateGateRoles(guild,liveRoles.get(unverified.id),liveRoles.get(verified.id),{quarantineRoleId:current.quarantine_role_id});
      await assertSafeChannelRoleOverwrites(guild,[unverified.id,verified.id,current.quarantine_role_id]);
      await verifiedStore(guild.id,userId,sid,db);
    } catch(error) {
      // Discord has no cross-system transaction. Compensate only our own grant.
      if (added || removed) {
        let live;
        try {
          live=await guild.members.fetch({user:userId,force:true});
          await compensateUnverified(guild,live,latestSession?.unverified_role_id||unverified.id,{restoreWhenSafe:true});
        } catch(rollbackError) {log('error','grant_rollback_failed',{guildId:guild.id,userId,error:shortenError(rollbackError)});}
        // Even a failed Unverified lookup/add/remove cannot suppress revocation
        // of the Verified role that this operation attempted to grant.
        if(added) {
          try {await (live||member).roles.remove(verified.id,'Spectrum Security: roll back incomplete verification');}
          catch(rollbackError) {log('error','verified_rollback_failed',{guildId:guild.id,userId,error:shortenError(rollbackError)});}
        }
      }
      throw error;
    }
    await audit(guild.id,userId,'turnstile_verified').catch(error=>
    log('warn','verification_audit_failed',{guildId:guild.id,error:shortenError(error)}));
    if (!services.auditEvent) void sendSecurityAlert(guild,'verification',`Member ${userId} completed identity verification and received the configured Verified role.`)
      .catch(error=>log('warn','verification_alert_failed',{guildId:guild.id,error:shortenError(error)}));
  });
}
export async function handleVerificationInteraction(interaction) {
  if (!verificationEnabled()) {
    const mine=(interaction.isButton()&&interaction.customId==='gate:start')||(interaction.isChatInputCommand()&&interaction.commandName==='verify');
    if (!mine) return false;
    await interaction.reply({content:'Verification is not enabled on this deployment.',flags:MessageFlags.Ephemeral});
    return true;
  }
  if (interaction.isButton()&&interaction.customId==='gate:start') return startChallenge(interaction);
  if (interaction.isChatInputCommand()&&interaction.commandName==='verify') return startChallenge(interaction);
  return false;
}
export async function repairGrants(client) {
  if (!verificationEnabled()) return;
  const sessions=await pendingGrants();
  for (const session of sessions) {
    try {
      const conf=await guildConfig(session.guild_id);
      if (!conf?.enabled) continue;
      const guild=await client.guilds.fetch(session.guild_id);
      await grantVerifiedRoles(guild,session.user_id,conf,session.session_id);
    } catch(error) {
      await markGrantFailure(session.guild_id,session.user_id,session.session_id,shortenError(error)).catch(()=>{});
      log('warn','grant_retry_failed',{guildId:session.guild_id,error:shortenError(error)});
    }
  }
}
