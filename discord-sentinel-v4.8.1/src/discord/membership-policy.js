import {PermissionFlagsBits as Permission} from 'discord.js';

// Positive allowlist: newly introduced permissions stay forbidden until reviewed.
// Verification may grant ordinary access, never administration or moderation.
const ORDINARY_ACCESS = [
  'ViewChannel','SendMessages','SendMessagesInThreads','CreatePublicThreads','CreatePrivateThreads',
  'ReadMessageHistory','AddReactions','EmbedLinks','AttachFiles','UseExternalEmojis','UseExternalStickers',
  'Connect','Speak','Stream','UseVAD','RequestToSpeak','UseApplicationCommands','UseEmbeddedActivities',
  'UseSoundboard','UseExternalSounds','SendVoiceMessages','SendPolls',
];
export const SAFE_VERIFIED_PERMISSIONS=ORDINARY_ACCESS.reduce((mask,name)=>{
  const permission=Permission[name];
  return typeof permission==='bigint'?mask|permission:mask;
},0n);

function bitfield(role) {
  const value=role?.permissions?.bitfield;
  if(typeof value!=='bigint'||value<0n) return null;
  return value;
}

/** Local predicate; the guild-aware assertion also rejects the default role. */
export function isSafeVerifiedRole(role) {
  const permissions=bitfield(role);
  return Boolean(role && typeof role.id==='string' && role.id && !role.managed && role.editable===true &&
    role.id!==role.guild?.id && permissions!==null && (permissions&~SAFE_VERIFIED_PERMISSIONS)===0n);
}

export function assertVerifiedRole(guild,role) {
  if(!guild?.id || !isSafeVerifiedRole(role) || role.id===guild.id ||
      (role.guild?.id && role.guild.id!==guild.id)) {
    throw new Error('Verified role must be an editable, unmanaged role below the bot with only safe ordinary-access permissions');
  }
  return role;
}

export function validateGateRoles(guild,unverified,verified,{quarantineRoleId=null}={}) {
  if(!unverified || !verified || unverified.id===verified.id || unverified.id===guild.id ||
      unverified.managed || unverified.editable!==true || bitfield(unverified)!==0n ||
      (unverified.guild?.id && unverified.guild.id!==guild.id) ||
      (quarantineRoleId && [unverified.id,verified.id].includes(quarantineRoleId))) {
    throw new Error('Gate roles must be distinct editable unmanaged roles; Unverified must have no guild permissions and neither may be Quarantined');
  }
  try {assertVerifiedRole(guild,verified);}
  catch {throw new Error('Gate roles require an empty Unverified role and a safe ordinary-access Verified role below the bot');}
}

export function memberHasQuarantineRole(member,config) {
  return Boolean(config?.quarantine_role_id && member?.roles?.cache?.has(config.quarantine_role_id));
}

/** Guild permission bits do not describe role-specific channel grants. Inspect
 * fresh overwrites too, before assigning any gate role to an ordinary member. */
export async function assertSafeChannelRoleOverwrites(guild,roleIds,{channels=null}={}) {
  if(!guild?.id || !Array.isArray(roleIds) || roleIds.length>10 ||
      roleIds.some(id=>id!==null && id!==undefined && (typeof id!=='string'||!id.length||id.length>100))) {
    throw new Error('Invalid gate role permission audit');
  }
  const ids=[...new Set(roleIds.filter(id=>id!==null&&id!==undefined))];
  if(!ids.length) throw new Error('At least one gate role must be audited');
  let fresh=channels;
  if(fresh===null) {
    if(typeof guild.channels?.fetch!=='function') throw new Error('Fresh channel role permissions cannot be verified');
    fresh=await guild.channels.fetch();
  }
  if(!fresh || typeof fresh.values!=='function') throw new Error('Fresh channel role permissions cannot be verified');
  for(const channel of fresh.values()) {
    if(!channel || (channel.guildId ?? channel.guild?.id)!==guild.id)
      throw new Error('Channel permission audit returned a foreign or unavailable channel');
    // Threads inherit their parent's overwrites; the parent is audited separately.
    if(channel.isThread?.()) continue;
    const overwrites=channel.permissionOverwrites?.cache;
    if(!overwrites || typeof overwrites.get!=='function')
      throw new Error('Channel role permission overwrites could not be verified');
    for(const id of ids) {
      const overwrite=overwrites.get(id);
      if(!overwrite) continue;
      const allow=overwrite.allow?.bitfield;
      if(overwrite.type!==0 || typeof allow!=='bigint' || allow<0n || (allow&~SAFE_VERIFIED_PERMISSIONS)!==0n) {
        throw new Error('Gate or quarantine role has a privileged or unsupported channel permission grant');
      }
    }
  }
  return true;
}
