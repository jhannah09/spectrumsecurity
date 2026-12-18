import { ChannelType, PermissionFlagsBits } from 'discord.js';
import { auditEvent, getPool, guildConfig, invalidateGuild } from '../db.js';
import { log } from '../logger.js';
import {protectQuarantineChannel} from '../security/quarantine.js';

const LOCKED_PERMISSIONS = {
  ViewChannel: false,
  SendMessages: false,
  SendMessagesInThreads: false,
  AddReactions: false,
  Connect: false
};

function patchable(channel) {
  return channel && !channel.isThread?.() && Boolean(channel.permissionOverwrites?.edit);
}

function unverifiedDenied(channel, roleId) {
  const overwritten = channel.permissionOverwrites?.cache.get(roleId);
  return Boolean(overwritten?.deny?.has(PermissionFlagsBits.ViewChannel));
}

export async function protectChannel(channel, config) {
  if (!patchable(channel) || channel.id === config.verification_channel_id) return 'skipped';
  if (channel.type !== ChannelType.GuildCategory && channel.permissionsLocked &&
      channel.parent && unverifiedDenied(channel.parent, config.unverified_role_id)) return 'inherited';
  if (unverifiedDenied(channel, config.unverified_role_id)) return 'already';
  await channel.permissionOverwrites.edit(
    config.unverified_role_id, LOCKED_PERMISSIONS,
    { reason: 'Spectrum Security: prevent unverified member channel access' }
  );
  return 'protected';
}

export async function protectExistingChannels(guild, config) {
  const all = await guild.channels.fetch();
  const channels = [...all.values()].filter(patchable)
    .sort((a,b)=> (a.type === ChannelType.GuildCategory ? -1 : 0) -
                  (b.type === ChannelType.GuildCategory ? -1 : 0));
  const outcome = { protected:0, inherited:0, already:0, skipped:0, errors:[] };
  // Explicitly sequential to let discord.js handle API rate limits and avoid large request bursts.
  for (const channel of channels) {
    try {
      const result = await protectChannel(channel, config);
      outcome[result] += 1;
    } catch (error) {
      outcome.errors.push(`${channel.name} (${channel.id}): ${error.message}`);
    }
  }
  return outcome;
}

export async function auditProtection(guild, config) {
  const channels = await guild.channels.fetch();
  const unprotected = [];
  let inspected = 0;
  for (const channel of channels.values()) {
    if (!patchable(channel) || channel.id === config.verification_channel_id) continue;
    inspected++;
    const ok = unverifiedDenied(channel, config.unverified_role_id) ||
      Boolean(channel.permissionsLocked && channel.parent &&
        unverifiedDenied(channel.parent, config.unverified_role_id));
    if (!ok) unprotected.push(channel.name);
  }
  const me = await guild.members.fetchMe();
  const unverified = await guild.roles.fetch(config.unverified_role_id).catch(()=>null);
  const verified = await guild.roles.fetch(config.verified_role_id).catch(()=>null);
  const findings = [];
  if (!me.permissions.has(PermissionFlagsBits.ManageRoles)) findings.push('Bot is missing Manage Roles.');
  if (!me.permissions.has(PermissionFlagsBits.ManageChannels)) findings.push('Bot is missing Manage Channels.');
  if (!unverified?.editable || !verified?.editable) findings.push('Both gate roles must be below the bot top role.');
  if (unverified?.permissions.has(PermissionFlagsBits.Administrator)) findings.push('Unverified role must NOT have Administrator.');
  if (verified?.permissions.has(PermissionFlagsBits.Administrator)) findings.push('Verified role should NOT have Administrator.');
  if (unprotected.length) findings.push(`${unprotected.length} channels do not deny Unverified ViewChannel.`);
  // This compatible-mode channel gate cannot prevent pre-role access immediately after joining.
  findings.push('Compatible mode has a brief join-to-role assignment window; configure Discord Rules Screening and strict verified-only channels for sensitive content.');
  return { inspected,unprotected,findings };
}

export async function handleNewChannel(channel) {
  if (!channel.guild || !patchable(channel)) return;
  const config = await guildConfig(channel.guild.id);
  if(!config) return;
  if(config.quarantine_enabled&&config.quarantine_role_id) {
    try {await protectQuarantineChannel(channel,config);}
    catch(error) {log('error','new_channel_quarantine_failed',{guildId:channel.guild.id,channelId:channel.id,error:error.message});}
  }
  if (!config.enabled || !config.auto_protect_new_channels) return;
  try {
    await protectChannel(channel,config);
  } catch (error) {
    log('error','new_channel_protection_failed',{guildId:channel.guild.id,channelId:channel.id,error:error.message});
    await auditEvent(channel.guild.id,null,'channel_protection_failed',{channelId:channel.id});
  }
}

export async function enableGate(guildId, actorId) {
  await getPool().execute(`UPDATE guild_security SET enabled=TRUE, auto_protect_new_channels=TRUE,updated_at=NOW()
    WHERE guild_id=?`,[guildId]);
  invalidateGuild(guildId);
  await auditEvent(guildId,actorId,'gate_enabled');
}
