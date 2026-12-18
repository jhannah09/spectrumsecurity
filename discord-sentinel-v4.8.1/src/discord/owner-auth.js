import {PermissionFlagsBits} from 'discord.js';

const ID=/^[1-9]\d{15,21}$/;
const validId=value=>typeof value==='string'&&ID.test(value);

/** Safe, plain-text diagnostics for an ephemeral command reply. Never treat a
 * role name, application owner, cached guild owner or numeric ID as authority. */
export class OwnerAuthorizationError extends Error {
  constructor(message,{code='OWNER_REQUIRED',guildId=null,ownerId=null,userId=null,cause}={}) {
    super(message,cause===undefined?undefined:{cause});
    this.name='OwnerAuthorizationError';
    this.code=code;
    this.guildId=validId(guildId)?guildId:null;
    this.ownerId=validId(ownerId)?ownerId:null;
    this.userId=validId(userId)?userId:null;
  }
}

function invokingUserId(interaction) {
  const userId=interaction?.user?.id;
  if(!validId(userId))throw new OwnerAuthorizationError('Could not verify your Discord user ID. Run this command from your user account inside the server.',
    {code:'INVOKER_ID_INVALID',guildId:interaction?.guildId});
  return userId;
}

/** guild.fetch() performs a fresh SDK lookup. Do not replace it with a cached
 * ownerId check or fall back to raw/unverified owner_id data on a failed read. */
export async function fetchGuildIdentity(interaction) {
  const guild=interaction?.guild,guildId=interaction?.guildId;
  if(!guild||typeof guild.fetch!=='function'||!validId(guildId)||!validId(guild.id))
    throw new OwnerAuthorizationError('Server ownership can only be verified inside a Discord server.',{code:'GUILD_REQUIRED'});
  if(guild.id!==guildId)throw new OwnerAuthorizationError('The command server does not match the available Discord server. Reconnect the bot and retry.',
    {code:'GUILD_ID_MISMATCH',guildId});
  let fresh;
  try {fresh=await guild.fetch();}
  catch(cause) {
    throw new OwnerAuthorizationError('Could not verify server ownership with Discord. Check the Discord connection and retry.',
      {code:'OWNER_LOOKUP_FAILED',guildId,cause});
  }
  if(!fresh||!validId(fresh.id)||fresh.id!==guildId||fresh.id!==guild.id)
    throw new OwnerAuthorizationError('Discord returned a different or unavailable server identity. Reconnect the bot and retry.',
      {code:'GUILD_ID_MISMATCH',guildId});
  if(!validId(fresh.ownerId))throw new OwnerAuthorizationError('Discord did not return a valid server owner ID. Reconnect the bot and retry.',
    {code:'OWNER_ID_UNAVAILABLE',guildId});
  return fresh;
}

function ownerRequired(fresh,userId) {
  return new OwnerAuthorizationError(`Only the current server owner can use this command. Discord owner ID: ${fresh.ownerId}. Your user ID: ${userId}.`,
    {code:'OWNER_REQUIRED',guildId:fresh.id,ownerId:fresh.ownerId,userId});
}

export async function requireGuildOwner(interaction) {
  const userId=invokingUserId(interaction),fresh=await fetchGuildIdentity(interaction);
  if(fresh.ownerId!==userId)throw ownerRequired(fresh,userId);
  return fresh;
}

/** Managers can inspect approved read-only command output. Only Discord's
 * freshly verified actual owner may mutate protection, even with Administrator.
 * A verified owner is not denied by missing/stale interaction permission bits. */
export async function authorizeGuildAccess(interaction,{ownerOnly=false}={}) {
  if(typeof ownerOnly!=='boolean')throw new TypeError('ownerOnly must be a boolean');
  const userId=invokingUserId(interaction),fresh=await fetchGuildIdentity(interaction);
  if(fresh.ownerId===userId)return fresh;
  if(ownerOnly)throw ownerRequired(fresh,userId);
  if(!interaction.memberPermissions?.has?.(PermissionFlagsBits.ManageGuild))
    throw new OwnerAuthorizationError(`Only server managers or the current server owner can inspect this command. Discord owner ID: ${fresh.ownerId}. Your user ID: ${userId}.`,
      {code:'MANAGER_REQUIRED',guildId:fresh.id,ownerId:fresh.ownerId,userId});
  return fresh;
}
