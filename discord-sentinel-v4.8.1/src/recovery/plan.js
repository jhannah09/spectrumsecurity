import { createHash, randomUUID } from 'node:crypto';
import { PermissionFlagsBits } from 'discord.js';
import { DANGEROUS_PERMISSIONS } from '../discord/defense-adapter.js';
import { canonicalJson, validateSnapshot } from './schema.js';

const SUPPORTED_CHANNELS = new Set([0,2,4,5,13,15,16]);
const TEXT_CHANNELS = new Set([0,5]);
const VOICE_CHANNELS = new Set([2,13]);
const FORUM_CHANNELS = new Set([15,16]);
const OPTION_KEYS = new Set(['mode','scope','ids','allowPrivileged','allowMemberOverwrites','allowSecurityDowngrade']);
const ID = /^[1-9]\d{15,21}$/;
const sortIds = (a,b) => a.id.localeCompare(b.id);

export function fingerprint(value) {
  return createHash('sha256').update(canonicalJson(value)).digest('hex');
}

/** Positions are advisory metadata, not a mutable privilege hierarchy in this plan. */
export function roleState(role) {
  return {
    name: role.name,
    color: role.color ?? 0,
    hoist: role.hoist === true,
    mentionable: role.mentionable === true,
    permissions: String(role.permissions ?? '0'),
  };
}

function tagState(tag) {
  return {
    name: tag.name,
    moderated: tag.moderated === true,
    emojiId: tag.emojiId ?? null,
    emojiName: tag.emojiName ?? null,
  };
}
function reactionState(value) {
  return value ? {emojiId:value.emojiId ?? null,emojiName:value.emojiName ?? null} : null;
}

/** Only fields supported by the captured channel type participate in drift checks. */
export function channelState(channel) {
  const value = {
    type: channel.type,
    name: channel.name,
    parentId: channel.parentId ?? null,
    permissionOverwrites: (channel.permissionOverwrites || []).map(overwrite => ({
      id: overwrite.id, type: overwrite.type, allow: String(overwrite.allow), deny: String(overwrite.deny),
    })).sort((a,b) => a.type-b.type || a.id.localeCompare(b.id)),
  };
  if (TEXT_CHANNELS.has(channel.type) || FORUM_CHANNELS.has(channel.type)) {
    value.topic = channel.topic ?? null;
    value.nsfw = channel.nsfw === true;
    value.rateLimitPerUser = channel.rateLimitPerUser ?? 0;
    value.defaultAutoArchiveDuration = channel.defaultAutoArchiveDuration ?? null;
  }
  if (VOICE_CHANNELS.has(channel.type)) {
    value.bitrate = channel.bitrate ?? null;
    value.userLimit = channel.userLimit ?? 0;
    value.rtcRegion = channel.rtcRegion ?? null;
    value.videoQualityMode = channel.videoQualityMode ?? null;
  }
  if (FORUM_CHANNELS.has(channel.type)) {
    value.availableTags = (channel.availableTags || []).map(tagState)
      .sort((a,b) => canonicalJson(a).localeCompare(canonicalJson(b)));
    value.defaultReactionEmoji = reactionState(channel.defaultReactionEmoji);
    value.defaultSortOrder = channel.defaultSortOrder ?? null;
    value.defaultForumLayout = channel.defaultForumLayout ?? null;
    value.defaultThreadRateLimitPerUser = channel.defaultThreadRateLimitPerUser ?? 0;
  }
  return value;
}

export function guildState(guild) {
  return {
    name: guild.name,
    description: guild.description ?? null,
    verificationLevel: guild.verificationLevel,
    explicitContentFilter: guild.explicitContentFilter,
    defaultMessageNotifications: guild.defaultMessageNotifications,
    afkTimeout: guild.afkTimeout,
    afkChannelId: guild.afkChannelId ?? null,
    systemChannelId: guild.systemChannelId ?? null,
    systemChannelFlags: String(guild.systemChannelFlags ?? '0'),
    preferredLocale: guild.preferredLocale,
  };
}

function normalizeOptions(options) {
  if (!options || typeof options!=='object' || Array.isArray(options) ||
      ![Object.prototype,null].includes(Object.getPrototypeOf(options))) throw new TypeError('Restore options must be a plain object');
  for (const key of Reflect.ownKeys(options)) {
    if (typeof key!=='string' || !OPTION_KEYS.has(key)) throw new TypeError('Unknown restore option');
    const descriptor=Object.getOwnPropertyDescriptor(options,key);
    if (!Object.hasOwn(descriptor,'value') || !descriptor.enumerable) throw new TypeError('Restore options must be enumerable data values');
  }
  const normalized = {
    mode: options.mode ?? 'missing', scope: options.scope ?? 'all', ids: options.ids ?? null,
    allowPrivileged: options.allowPrivileged ?? false,
    allowMemberOverwrites: options.allowMemberOverwrites ?? false,
    allowSecurityDowngrade: options.allowSecurityDowngrade ?? false,
  };
  if (!['missing','rollback'].includes(normalized.mode)) throw new TypeError('Restore mode must be missing or rollback');
  if (!['all','roles','channels','settings'].includes(normalized.scope)) throw new TypeError('Invalid restore scope');
  for (const key of ['allowPrivileged','allowMemberOverwrites','allowSecurityDowngrade']) {
    if (typeof normalized[key]!=='boolean') throw new TypeError(`${key} must be boolean`);
  }
  if (normalized.ids!==null) {
    if (!Array.isArray(normalized.ids) || !normalized.ids.length || normalized.ids.length>50 ||
        normalized.ids.some(id => typeof id!=='string' || !ID.test(id))) throw new TypeError('Select between 1 and 50 valid object IDs');
    if (new Set(normalized.ids).size!==normalized.ids.length) throw new TypeError('Selected IDs must be unique');
    normalized.ids = [...normalized.ids].sort();
  }
  if (normalized.mode==='rollback' && !normalized.ids) throw new Error('Selective rollback requires explicit object IDs');
  return normalized;
}

function dangerousRole(after,before) {
  return ((BigInt(after.permissions)&~BigInt(before?.permissions || '0')) & DANGEROUS_PERMISSIONS)!==0n;
}
function dangerousOverwrites(after,before) {
  const previous = new Map((before?.permissionOverwrites || []).map(overwrite => [`${overwrite.type}:${overwrite.id}`,overwrite]));
  const next = new Set(after.permissionOverwrites.map(overwrite => `${overwrite.type}:${overwrite.id}`));
  return after.permissionOverwrites.some(overwrite => {
    const old = previous.get(`${overwrite.type}:${overwrite.id}`);
    const added = BigInt(overwrite.allow)&~BigInt(old?.allow || '0');
    const removedDeny = BigInt(old?.deny || '0')&~BigInt(overwrite.deny);
    return ((added|removedDeny)&DANGEROUS_PERMISSIONS)!==0n;
  }) || [...previous].some(([key,overwrite]) => !next.has(key) && (BigInt(overwrite.deny)&DANGEROUS_PERMISSIONS)!==0n);
}

/**
 * Build an inspectable, non-destructive restore. Current IDs establish identity;
 * names never adopt objects. Missing dependencies are reported, not invented.
 */
export function buildRestorePlan(snapshotInput,currentInput,options={},now=Date.now()) {
  const snapshot=validateSnapshot(snapshotInput), current=validateSnapshot(currentInput);
  if (snapshot.guildId!==current.guildId) throw new Error('Snapshot belongs to a different server');
  if (!Number.isSafeInteger(now) || now<0 || now>Number.MAX_SAFE_INTEGER-3_600_000) throw new TypeError('Invalid restore planning time');
  const settings=normalizeOptions(options);
  const selected=settings.ids ? new Set(settings.ids) : null;
  const rolesById=new Map(current.roles.map(role => [role.id,role]));
  const everyoneBypassesPrivacy=(BigInt(rolesById.get(current.guildId).permissions)&PermissionFlagsBits.Administrator)!==0n;
  const channelsById=new Map(current.channels.map(channel => [channel.id,channel]));
  const eligible = new Set([
    ...(['all','roles'].includes(settings.scope)?snapshot.roles.map(role=>role.id):[]),
    ...(['all','channels'].includes(settings.scope)?snapshot.channels.map(channel=>channel.id):[]),
    ...(['all','settings'].includes(settings.scope)?[snapshot.guildId]:[]),
  ]);
  if (selected && [...selected].some(id=>!eligible.has(id))) throw new Error('A selected object is absent from the snapshot or outside the selected scope');
  const plan={version:1,guildId:snapshot.guildId,snapshotCreatedAt:snapshot.createdAt,createdAt:now,expiresAt:now+3_600_000,
    options:settings,actions:[],mappings:[],warnings:[...snapshot.warnings],unsupported:[...snapshot.excluded]};
  const mappings=new Map(),actions=new Map();
  const mappingKey=(kind,id)=>`${kind}:${id}`;
  for(const [kind,objects,present] of [['role',snapshot.roles,rolesById],['channel',snapshot.channels,channelsById]]) {
    for(const object of objects) {
      const mapping={kind,oldId:object.id,newId:present.has(object.id)?object.id:null,status:present.has(object.id)?'existing':'unresolved'};
      plan.mappings.push(mapping);mappings.set(mappingKey(kind,object.id),mapping);
    }
  }
  function addAction(kind,objectType,object,before,after) {
    const action={id:randomUUID(),kind,oldId:objectType==='guild'?snapshot.guildId:object.id,objectType,
      status:'planned',reason:null,before,after,deps:[],dangerous:false};
    if (objectType!=='guild') action.requestedPosition=object.position;
    plan.actions.push(action);actions.set(mappingKey(objectType,action.oldId),action);return action;
  }
  function stop(action,status,reason) {action.status=status;action.reason=reason;return action;}
  const wanted = (kind,id)=>['all',kind==='role'?'roles':kind==='channel'?'channels':'settings'].includes(settings.scope) && (!selected||selected.has(id));
  const same=(a,b)=>fingerprint(a)===fingerprint(b);
  function existingMode(action) {
    if (!action.before) return false;
    if (same(action.before,action.after)) {stop(action,'skipped','Configuration already matches snapshot');return true;}
    if (settings.mode==='missing') {stop(action,'skipped','Existing object preserved; select explicit IDs in rollback mode to change it');return true;}
    return false;
  }
  for (const role of [...snapshot.roles].sort((a,b)=>a.position-b.position || sortIds(a,b))) {
    if (!wanted('role',role.id)) continue;
    const live=rolesById.get(role.id),before=live?roleState(live):null,after=roleState(role);
    const action=addAction(live?'role_update':'role_create','role',role,before,after);
    if (role.everyone || role.managed || live?.everyone || live?.managed) {
      stop(action,'skipped',live?'Managed and @everyone roles are mapped without modification':'Managed or @everyone role is absent and cannot be recreated');continue;
    }
    if (existingMode(action)) continue;
    action.dangerous=dangerousRole(after,before);
    if (action.dangerous && !settings.allowPrivileged) stop(action,'blocked','Restoring this role adds dangerous permissions; explicit privileged-restore approval is required');
  }
  function dependency(action,kind,oldId) {
    if (!oldId || action.deps.some(dep=>dep.kind===kind&&dep.oldId===oldId)) return;
    action.deps.push({kind,oldId});
    const mapping=mappings.get(mappingKey(kind,oldId));
    const create=actions.get(mappingKey(kind,oldId));
    if (!mapping || (!mapping.newId && !(create?.status==='planned' && create.kind.endsWith('_create'))))
      stop(action,'blocked',`Unresolved ${kind} dependency ${oldId}; include a restorable dependency in the selection or review manually`);
  }
  const channelOrder=(a,b)=>(a.type===4?0:1)-(b.type===4?0:1) || a.position-b.position || sortIds(a,b);
  for (const channel of [...snapshot.channels].sort(channelOrder)) {
    if (!wanted('channel',channel.id)) continue;
    const live=channelsById.get(channel.id),before=live?channelState(live):null,after=channelState(channel);
    const action=addAction(live?'channel_update':'channel_create','channel',channel,before,after);
    if (!SUPPORTED_CHANNELS.has(channel.type)) {stop(action,'blocked','Unsupported channel type requires manual reconstruction');continue;}
    if (live && live.type!==channel.type) {stop(action,'blocked','Existing channel type changed; implicit type conversion or deletion is not allowed');continue;}
    if (existingMode(action)) continue;
    if (everyoneBypassesPrivacy) stop(action,'blocked','Current @everyone Administrator bypasses channel privacy; correct it manually before restoring channels');
    if ([...after.permissionOverwrites,...(before?.permissionOverwrites || [])].some(overwrite=>overwrite.type===1) && !settings.allowMemberOverwrites)
      stop(action,'blocked','Member-specific overwrites require explicit approval; no privacy denies will be silently omitted');
    action.dangerous=dangerousOverwrites(after,before);
    if (action.dangerous && !settings.allowPrivileged) stop(action,'blocked','Restoring channel overwrites adds dangerous permissions or removes dangerous denies; explicit privileged approval is required');
    if (channel.parentId) dependency(action,'channel',channel.parentId);
    for (const overwrite of after.permissionOverwrites) if (overwrite.type===0) dependency(action,'role',overwrite.id);
    if (FORUM_CHANNELS.has(channel.type)) plan.unsupported.push('Forum/media tags may receive new IDs; existing posts and thread tag references are not reconstructed');
  }
  if (wanted('guild',snapshot.guildId)) {
    const before=guildState(current.guild),after=guildState(snapshot.guild);
    const action=addAction('guild_update','guild',{id:snapshot.guildId},before,after);
    if (!existingMode(action)) {
      const downgrade=after.verificationLevel<before.verificationLevel || after.explicitContentFilter<before.explicitContentFilter;
      if (downgrade && !settings.allowSecurityDowngrade) stop(action,'blocked','Guild safety settings would be lowered; explicit security-downgrade approval is required');
      if (after.afkChannelId) dependency(action,'channel',after.afkChannelId);
      if (after.systemChannelId) dependency(action,'channel',after.systemChannelId);
    }
  }
  if (plan.actions.some(action=>action.objectType!=='guild' && action.status==='planned')) {
    plan.warnings.push('Role and channel positions are advisory only; exact ordering and privilege hierarchy require owner review after restoration');
    plan.unsupported.push('Exact role/channel position and hierarchy restoration is not automatically performed');
  }
  if (plan.actions.some(action=>action.objectType==='channel' && action.status==='planned'))
    plan.warnings.push('Channel restoration can change visibility and access; inspect every permission overwrite before executing');
  if (plan.actions.some(action=>action.status==='blocked'))
    plan.warnings.push('Blocked actions and unresolved dependencies will remain unmodified and must be reviewed individually');
  plan.warnings=[...new Set(plan.warnings)];plan.unsupported=[...new Set(plan.unsupported)];
  return plan;
}
