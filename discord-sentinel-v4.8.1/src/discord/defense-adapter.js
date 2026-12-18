import { AuditLogEvent, PermissionFlagsBits } from 'discord.js';

// Keep permission interpretation at the Discord boundary. Detection consumes a
// small, version-independent event vocabulary instead of raw Gateway payloads.
export const DANGEROUS_PERMISSIONS = [
  PermissionFlagsBits.Administrator,
  PermissionFlagsBits.ManageGuild,
  PermissionFlagsBits.ManageRoles,
  PermissionFlagsBits.ManageChannels,
  PermissionFlagsBits.ManageWebhooks,
  PermissionFlagsBits.BanMembers,
  PermissionFlagsBits.KickMembers,
  PermissionFlagsBits.ModerateMembers,
  PermissionFlagsBits.MentionEveryone
].reduce((mask, permission) => mask | permission, 0n);

const AUDIT_KINDS = new Map([
  [AuditLogEvent.ChannelCreate, 'channel_create'],
  [AuditLogEvent.ChannelDelete, 'channel_delete'],
  [AuditLogEvent.RoleDelete, 'role_delete'],
  [AuditLogEvent.MemberBanAdd, 'member_ban'],
  [AuditLogEvent.MemberKick, 'member_kick'],
  [AuditLogEvent.WebhookCreate, 'webhook_create'],
  [AuditLogEvent.WebhookUpdate,'webhook_update'],
  [AuditLogEvent.ChannelUpdate,'channel_update'],
  [AuditLogEvent.IntegrationCreate,'integration_create'],
  [AuditLogEvent.BotAdd, 'bot_add'],
  // v4.5 coverage of additional destructive actions.
  [AuditLogEvent.RoleCreate, 'role_create'],
  [AuditLogEvent.WebhookDelete, 'webhook_delete'],
  [AuditLogEvent.EmojiDelete, 'emoji_delete'],
  [AuditLogEvent.StickerDelete, 'sticker_delete'],
  [AuditLogEvent.GuildUpdate, 'guild_update'],
  [AuditLogEvent.MemberPrune, 'member_prune']
]);

// Spectrum Security itself creates roles (join gate, quarantine, recovery) and edits guild
// settings (recovery). Journal corroboration for those flows covers other kinds,
// so its own executions of these two kinds are not scored. This is a deliberate
// trade-off: a stolen bot token creating roles/editing the guild is not flagged
// by these two signals, while deletions, bans, grants and overwrites still are.
const SELF_EXEMPT_KINDS = new Set(['role_create', 'guild_update','channel_update','role_update']);

function permissionValue(value) {
  const raw = value?.bitfield ?? value;
  if (typeof raw === 'number' && !Number.isSafeInteger(raw)) return null;
  if (!['bigint', 'number', 'string'].includes(typeof raw) || !/^\d+$/.test(String(raw))) return null;
  try { return BigInt(raw); } catch { return null; }
}

// Permissions that let an account destroy or seize a server. If @everyone holds one,
// removing an attacker's roles does not remove their ability to act, so role-removal
// containment must refuse. The remaining dangerous bits (Mention @everyone, Timeout
// Members) cannot delete channels, roles or members: they are still stripped from any
// ROLE the attacker holds, but a default @everyone grant of them must not disable
// containment, or containment would silently never run on many ordinary servers.
export const STRONG_DANGEROUS_PERMISSIONS = [
  PermissionFlagsBits.Administrator,
  PermissionFlagsBits.ManageGuild,
  PermissionFlagsBits.ManageRoles,
  PermissionFlagsBits.ManageChannels,
  PermissionFlagsBits.ManageWebhooks,
  PermissionFlagsBits.BanMembers,
  PermissionFlagsBits.KickMembers
].reduce((mask, permission) => mask | permission, 0n);

function strongDangerous(role) {
  const permissions = permissionValue(role?.permissions);
  return permissions !== null && (permissions & STRONG_DANGEROUS_PERMISSIONS) !== 0n;
}

function dangerous(role) {
  const permissions = permissionValue(role?.permissions);
  return permissions !== null && (permissions & DANGEROUS_PERMISSIONS) !== 0n;
}

function changesOf(entry) {
  return Array.isArray(entry.changes) ? entry.changes : [];
}

export function normalizeAuditEntry(entry, guild, botUserId, now = Date.now(), {unverifiedRoleId=null} = {}) {
  const actorId = entry?.executorId ?? entry?.executor?.id ?? null;
  const targetId = entry?.targetId ?? entry?.target?.id;
  const occurredAt = entry?.createdTimestamp;
  if (!entry?.id || !guild?.id || (actorId!==null && typeof actorId!=='string') ||
      !Number.isFinite(now) || !Number.isFinite(occurredAt) || occurredAt <= 0 ||
      now - occurredAt > 120_000 || occurredAt - now > 30_000) return null;

  let kind = AUDIT_KINDS.get(entry.action);
  const details = { source: 'audit', auditAction: entry.action };
  // A stolen copy of this bot's token uses the same Discord identity. Do not
  // exempt that identity globally; expected restore calls need journal evidence.
  if (actorId !== null && actorId === botUserId) details.selfExecutor = true;
  if(entry.action===AuditLogEvent.RoleUpdate && targetId && changesOf(entry).some(x=>x.key==='name')
      && !changesOf(entry).some(x=>x.key==='permissions'))kind='role_update';
  else if (entry.action === AuditLogEvent.RoleUpdate) {
    const change = changesOf(entry).find(item => item.key === 'permissions');
    const before = permissionValue(change?.old);
    const after = permissionValue(change?.new);
    if (!targetId || before === null || after === null) return null;
    const added = (after & ~before) & DANGEROUS_PERMISSIONS;
    if (added === 0n) return null;
    kind = 'privilege_grant';
    details.roleIds = [targetId];
    details.recipientId = null;
    details.addedPermissions = added.toString();
  } else if (entry.action === AuditLogEvent.MemberRoleUpdate) {
    if (!targetId) return null;
    const addedRoles = changesOf(entry).filter(item => item.key === '$add')
      .flatMap(item => Array.isArray(item.new) ? item.new : []);
    const riskyRoleIds = [...new Set(addedRoles.map(item => item?.id)
      .filter(id => typeof id === 'string' && dangerous(guild.roles?.cache?.get(id))))];
    if (!riskyRoleIds.length) return null;
    kind = 'privilege_grant';
    details.roleIds = riskyRoleIds;
    details.recipientId = targetId;
  }
  if ([AuditLogEvent.ChannelOverwriteCreate,AuditLogEvent.ChannelOverwriteUpdate].includes(entry.action)) {
    const allow=changesOf(entry).find(change=>change.key==='allow');
    const before=allow ? permissionValue(allow.old ?? (entry.action===AuditLogEvent.ChannelOverwriteCreate?'0':null)) : null;
    const after=permissionValue(allow?.new);
    if (before!==null && after!==null && ((after&~before)&DANGEROUS_PERMISSIONS)!==0n) kind='permission_overwrite';
    const denied=changesOf(entry).find(change=>change.key==='deny');
    const deniedBefore=permissionValue(denied?.old),deniedAfter=permissionValue(denied?.new);
    const overwriteId=entry.extra?.id ?? entry.options?.id;
    if (unverifiedRoleId && overwriteId===unverifiedRoleId && deniedBefore!==null && deniedAfter!==null &&
        (deniedBefore&PermissionFlagsBits.ViewChannel)!==0n && (deniedAfter&PermissionFlagsBits.ViewChannel)===0n)
      kind='gate_overwrite_removed';
    if(kind) details.overwriteId=overwriteId ?? null;
  } else if (entry.action===AuditLogEvent.ChannelOverwriteDelete && unverifiedRoleId &&
      (entry.extra?.id ?? entry.options?.id)===unverifiedRoleId) {
    kind='gate_overwrite_removed';details.overwriteId=unverifiedRoleId;
  }
  if (!kind) return null;
  if (details.selfExecutor === true && SELF_EXEMPT_KINDS.has(kind)) return null;
  if (kind === 'guild_update') {
    details.changedKeys = changesOf(entry).map(item => item?.key)
      .filter(key => typeof key === 'string' && key.length <= 40).slice(0, 10);
  }
  return {
    id: `audit:${entry.id}`, guildId: guild.id, actorId,
    targetId: targetId ?? null, kind, occurredAt, details
  };
}

export function normalizeJoin(member, youngAccountDays, now = Date.now()) {
  const occurredAt = member?.joinedTimestamp;
  if (!member?.id || !member?.guild?.id || !Number.isFinite(occurredAt) || occurredAt <= 0 ||
      !Number.isFinite(now) || now - occurredAt > 120_000 || occurredAt - now > 30_000 ||
      !Number.isFinite(youngAccountDays) || youngAccountDays < 0) return null;
  const createdAt = member.user?.createdTimestamp;
  const ageDays = Number.isFinite(createdAt) && createdAt <= occurredAt
    ? (occurredAt - createdAt) / 86_400_000 : null;
  return {
    // A leave/rejoin is a new event. A duplicate delivery of one membership is not.
    id: `join:${member.id}:${occurredAt}`, guildId: member.guild.id,
    actorId: member.id, targetId: member.id, kind: 'member_join', occurredAt,
    details: { young: ageDays !== null && ageDays < youngAccountDays,
      accountAgeDays: ageDays, isBot: Boolean(member.user?.bot) }
  };
}

export async function planContainment(guild, actorId) {
  const blocked = (reason, member = null) => ({ member, roles: [], blocked: reason });
  if (!actorId) return blocked('missing_actor');
  if (actorId === guild.ownerId) return blocked('guild_owner_cannot_be_contained');
  if (actorId === guild.client?.user?.id) return blocked('self_action');

  const me = await guild.members.fetchMe({ force: true });
  if (actorId === me.id) return blocked('self_action');
  if (!me.permissions.has(PermissionFlagsBits.ManageRoles)) return blocked('bot_missing_manage_roles');
  // Fetch roles and member before planning; cached membership may predate an attack.
  await guild.roles.fetch();
  const member = await guild.members.fetch({ user: actorId, force: true });
  if (!member?.manageable) return blocked('actor_not_manageable', member);
  if (!member.roles?.highest || !me.roles?.highest ||
      member.roles.highest.comparePositionTo(me.roles.highest) >= 0) {
    return blocked('actor_not_below_bot', member);
  }

  const everyone = guild.roles.everyone ?? guild.roles.cache.get(guild.id);
  if (!everyone || permissionValue(everyone.permissions) === null) {
    return blocked('everyone_permissions_unavailable', member);
  }
  if (strongDangerous(everyone)) return blocked('dangerous_everyone_permissions', member);
  const roles = [...member.roles.cache.values()]
    .filter(role => role.id !== guild.id && dangerous(role));
  if (roles.some(role => role.managed)) return blocked('dangerous_managed_role', member);
  if (roles.some(role => !role.editable)) return blocked('dangerous_role_not_editable', member);
  if (!roles.length) return blocked('no_removable_dangerous_roles', member);

  roles.sort((a, b) => b.position - a.position || a.id.localeCompare(b.id));
  return {
    member,
    roles: roles.map(role => ({ id: role.id, name: role.name,
      permissions: permissionValue(role.permissions).toString() })),
    blocked: null
  };
}

// A renamed role is safe to identify by ID; changed privileges require review.
// The caller separately checks role editability and current member hierarchy.
export function roleStillMatches(role, snapshot) {
  if (!role || !snapshot || role.id !== snapshot.id) return false;
  const current = permissionValue(role.permissions);
  const saved = permissionValue(snapshot.permissions);
  return current !== null && saved !== null && current === saved;
}
