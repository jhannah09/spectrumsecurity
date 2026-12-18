import {PermissionFlagsBits as P,GuildMFALevel} from 'discord.js';
import {DANGEROUS_PERMISSIONS,STRONG_DANGEROUS_PERMISSIONS as STRONG} from '../discord/defense-adapter.js';

/**
 * Read-only server hardening audit.
 *
 * Anti-nuke detection is reactive: it can only contain an account that Spectrum Security is
 * actually able to act on. These checks look for the conditions that make
 * containment fail (role hierarchy, integration-only permissions, unneeded
 * Administrator bots, missing 2FA for moderators) BEFORE an attack. Nothing is
 * changed in the server. The analysis is a pure function over a plain snapshot.
 */
export const MEMBER_SCAN_LIMIT = 5000;
const LIST_LIMIT = 8;
const REPORT_BUDGET = 1900;
const MANY_ADMINS = 5;

const WEAK = P.ModerateMembers | P.MentionEveryone;
const ORDER = { critical: 0, high: 1, medium: 2, info: 3 };

function permissionNames(bits) {
  return Object.entries(P).filter(([, bit]) => (bits & bit) !== 0n).map(([name]) => name);
}

/** Fresh, bounded Discord reads converted into plain data. No mutations. */
export async function collectHardeningSnapshot(guild, { memberLimit = MEMBER_SCAN_LIMIT } = {}) {
  if (!guild?.id || typeof guild.fetch !== 'function') throw new Error('Guild cannot be inspected');
  const fresh = await guild.fetch();
  if (!fresh || fresh.id !== guild.id) throw new Error('Fresh guild identity mismatch');
  const [roleList, me] = await Promise.all([fresh.roles.fetch(), fresh.members.fetchMe({ force: true })]);
  const roles = [...roleList.values()].map(role => ({
    id: role.id, name: String(role.name ?? '').slice(0, 60), position: Number(role.position) || 0,
    managed: Boolean(role.managed), permissions: String(role.permissions?.bitfield ?? role.permissions ?? '0')
  }));
  let members = null;
  const memberCount = Number(fresh.memberCount) || 0;
  // Large servers are not scanned member by member: that would be a very heavy
  // Gateway request. Role-level checks still run and the report says so.
  if (memberCount <= memberLimit) {
    const all = await fresh.members.fetch();
    members = [...all.values()].map(member => ({
      id: member.id, bot: Boolean(member.user?.bot), roleIds: [...(member.roles?.cache?.keys?.() ?? [])]
    }));
  }
  return {
    guildId: fresh.id, ownerId: fresh.ownerId, botId: me.id, mfaLevel: Number(fresh.mfaLevel) || 0,
    botPermissions: String(me.permissions?.bitfield ?? '0'), botHighestPosition: Number(me.roles?.highest?.position) || 0,
    botRoleIds: [...(me.roles?.cache?.keys?.() ?? [])], memberCount, roles, members
  };
}

export function evaluateHardening(snapshot, policy = {}) {
  const findings = [];
  const add = (severity, code, message) => findings.push({ severity, code, message });
  const mention = id => `<@${id}>`;
  const list = ids => {
    const shown = ids.slice(0, LIST_LIMIT).map(mention).join(' ');
    return ids.length > LIST_LIMIT ? `${shown} and ${ids.length - LIST_LIMIT} more` : shown;
  };

  const botPerms = BigInt(snapshot.botPermissions);
  const botIsAdmin = (botPerms & P.Administrator) !== 0n;
  const botCan = bit => botIsAdmin || (botPerms & bit) !== 0n;
  const botPos = snapshot.botHighestPosition;
  const botRoleIds = new Set(snapshot.botRoleIds ?? []);

  if (!botCan(P.ViewAuditLog)) add('critical', 'no_audit_log', 'Spectrum Security lacks View Audit Log, so it cannot see who performed an action and anti-nuke detection is blind.');
  if (!botCan(P.ManageRoles)) add('high', 'no_manage_roles', 'Spectrum Security lacks Manage Roles, so it cannot remove an attacker’s dangerous roles.');
  if ((policy.banAttackingBots || policy.banUserAttackers) && !botCan(P.BanMembers)) {
    add('high', 'no_ban_members', 'Attacker bans are enabled but Spectrum Security lacks Ban Members, so every ban will be refused.');
  }
  if (botIsAdmin) add('medium', 'bot_admin', 'Spectrum Security itself holds Administrator. Grant only the permissions it needs; a leaked bot token with Administrator is a full takeover.');

  // Mirrors planContainment(): role-removal containment refuses while @everyone holds
  // a permission that can destroy or seize the server (STRONG), because removing an
  // attacker's roles would not remove it. Mention @everyone / Timeout Members on
  // @everyone do not disable containment, but raiders use them.
  const everyone = snapshot.roles.find(role => role.id === snapshot.guildId);
  if (everyone) {
    const bits = BigInt(everyone.permissions);
    if ((bits & STRONG) !== 0n) {
      add('critical', 'everyone_dangerous', `@everyone grants ${permissionNames(bits & STRONG).join(', ')}. Every member, including brand-new accounts and raiders, has these, and Spectrum Security’s role-removal containment is disabled while this is true.`);
    } else if ((bits & WEAK) !== 0n) {
      add('medium', 'everyone_weak', `@everyone grants ${permissionNames(bits & WEAK).join(', ')}. Raiders use this for mass pings. It does not disable Spectrum Security’s containment, but a staff role is a safer place for it.`);
    }
  }

  if (snapshot.mfaLevel !== GuildMFALevel.Elevated) {
    add('high', 'mfa_off', 'Two-factor authentication is not required for moderator actions. A hijacked staff account without 2FA can still delete channels or ban members. Only the server owner can enable this.');
  }

  const roleMap = new Map(snapshot.roles.map(role => [role.id, role]));
  const dangerousRoles = snapshot.roles.filter(role => role.id !== snapshot.guildId && (BigInt(role.permissions) & DANGEROUS_PERMISSIONS) !== 0n);
  const aboveBot = dangerousRoles.filter(role => role.position >= botPos && !botRoleIds.has(role.id));
  if (aboveBot.length) {
    add('medium', 'roles_above_bot', `${aboveBot.length} role(s) with dangerous permissions sit at or above Spectrum Security’s top role (${aboveBot.slice(0, LIST_LIMIT).map(role => role.name).join(', ')}). Accounts that rely on them cannot be contained or banned. That is acceptable for people you fully trust, but a compromise of one defeats containment.`);
  }

  if (!snapshot.members) {
    add('info', 'member_scan_skipped', `Member-level checks were skipped because this server has ${snapshot.memberCount} members (limit ${MEMBER_SCAN_LIMIT}). Only role-level checks ran.`);
  } else {
    const uncontainable = [], adminBots = [], humanAdmins = [], dangerousById = new Map();
    for (const member of snapshot.members) {
      if (member.id === snapshot.ownerId || member.id === snapshot.botId) continue;
      let perms = 0n, highest = 0, managedDanger = false;
      for (const roleId of member.roleIds) {
        const role = roleMap.get(roleId);
        if (!role || role.id === snapshot.guildId) continue;
        const bits = BigInt(role.permissions);
        perms |= bits;
        highest = Math.max(highest, role.position);
        if ((bits & DANGEROUS_PERMISSIONS) !== 0n && role.managed) managedDanger = true;
      }
      if ((perms & DANGEROUS_PERMISSIONS) === 0n) continue;
      const admin = (perms & P.Administrator) !== 0n;
      dangerousById.set(member.id, admin);
      if (admin && member.bot) adminBots.push(member.id);
      if (admin && !member.bot) humanAdmins.push(member.id);
      // Mirrors planContainment(): actor_not_below_bot, then dangerous_managed_role.
      // A dangerous role at/above the bot implies highest >= botPos, so it is covered by 'above'.
      const reason = highest >= botPos ? 'above' : managedDanger ? 'managed' : null;
      if (reason) uncontainable.push({ id: member.id, admin, reason });
    }
    if (uncontainable.length) {
      const count = reason => uncontainable.filter(item => item.reason === reason).length;
      const detail = [
        count('above') ? `${count('above')} sit at or above Spectrum Security’s top role` : null,
        count('managed') ? `${count('managed')} receive them through integration roles Spectrum Security cannot edit` : null
      ].filter(Boolean).join('; ');
      add(uncontainable.some(item => item.admin) ? 'high' : 'medium', 'uncontainable',
        `${uncontainable.length} account(s) with dangerous permissions cannot be contained by Spectrum Security: ${detail}. ${list(uncontainable.map(item => item.id))}`);
    }
    if (adminBots.length) {
      add('high', 'admin_bots', `${adminBots.length} other bot(s) hold Administrator: ${list(adminBots)}. Each leaked token is a full-server nuke; replace Administrator with only the permissions each bot needs.`);
    }
    if (humanAdmins.length > MANY_ADMINS) {
      add('medium', 'many_admins', `${humanAdmins.length} members besides the owner hold Administrator. Every one of them is an account an attacker can hijack.`);
    }
    const trustedExposed = (policy.trustedActorIds ?? []).filter(id => dangerousById.has(id));
    if (trustedExposed.length) {
      add('medium', 'trusted_blind_spot', `${trustedExposed.length} trusted account(s) hold dangerous permissions: ${list(trustedExposed)}. Their raised threshold means a compromise can do more damage before Spectrum Security acts.`);
    }
  }

  if (policy.mode === 'observe') add('info', 'observe_mode', 'Defense is in observe mode: incidents are recorded but nothing is enforced.');
  if (policy.alertChannelId === null || policy.alertChannelId === undefined) {
    add('medium', 'no_alert_channel', 'No private alert channel is configured, so incidents will not reach your staff. Use /defense alerts.');
  }
  if (!findings.some(item => ORDER[item.severity] < ORDER.info)) {
    add('info', 'clean', 'None of the checks found a weakness. This audit covers permissions, hierarchy and 2FA only; it does not test detection or recovery.');
  }

  findings.sort((a, b) => ORDER[a.severity] - ORDER[b.severity]);
  const summary = { critical: 0, high: 0, medium: 0, info: 0 };
  for (const item of findings) summary[item.severity]++;
  return { findings, summary, memberScan: Boolean(snapshot.members), inspectedMembers: snapshot.members?.length ?? 0, memberCount: snapshot.memberCount };
}

export function formatHardeningReport(result) {
  const { summary } = result;
  const head = `**Spectrum Security hardening audit** — ${summary.critical} critical · ${summary.high} high · ${summary.medium} medium · ${summary.info} info\n` +
    `Members inspected: ${result.memberScan ? `${result.inspectedMembers}/${result.memberCount}` : `none (${result.memberCount} members)`}. Read-only; nothing was changed.\n`;
  let body = '', omitted = 0;
  for (const item of result.findings) {
    const line = `\n**${item.severity.toUpperCase()}** ${item.message.length > 420 ? `${item.message.slice(0, 417)}...` : item.message}\n`;
    if (head.length + body.length + line.length > REPORT_BUDGET - 60) { omitted++; continue; }
    body += line;
  }
  return head + body + (omitted ? `\n…and ${omitted} more finding(s) omitted to fit one message.` : '');
}
