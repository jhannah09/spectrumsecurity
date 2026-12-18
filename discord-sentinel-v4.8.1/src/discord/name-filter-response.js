import { matchName } from '../core/name-filter.js';
import { shortenError } from '../core/policy.js';
import { auditEvent } from '../db.js';
import { sendSecurityAlert } from '../alerts/dispatcher.js';
import { quarantineMember } from '../security/quarantine.js';
import { log } from '../logger.js';

const DESCRIPTION = Object.freeze({
  alerted: 'Staff were alerted; no action was taken.',
  quarantined: 'The member was quarantined.',
  quarantine_failed: 'Quarantine did not complete, so staff review is needed.'
});

/**
 * Apply the owner-configured username filter to one joining member. Never throws:
 * a filter problem must not interrupt anti-nuke or raid processing of the same join.
 * Quarantine is attempted only in `quarantine` mode and degrades to an alert when
 * quarantine is not configured (it needs the join gate record; see PROTECTION_UPGRADE.md).
 * The alert names the pattern and field, never the member's raw name.
 */
export async function checkJoinName(member, conf, db, services = {}) {
  try {
    const filter = conf?.policy?.usernameFilter;
    if (!filter || filter.mode === 'off') return null;
    const guild = member.guild;
    if (member.id === guild.ownerId || member.id === guild.client?.user?.id) return null;
    const hit = matchName(filter, { username: member.user?.username, globalName: member.user?.globalName, displayName: member.displayName });
    if (!hit) return null;

    let outcome = 'alerted', problem = null;
    if (filter.mode === 'quarantine') {
      try {
        const result = await (services.quarantineMember || quarantineMember)(guild, member.id, { source: 'antinuke', db });
        if (result?.status === 'active') outcome = 'quarantined';
        else { outcome = 'quarantine_failed'; problem = `case status ${String(result?.status ?? 'unknown')}`; }
      } catch (error) { outcome = 'quarantine_failed'; problem = shortenError(error); }
    }
    await (services.auditEvent || auditEvent)(guild.id, member.id, 'username_filter_match',
      { kind: hit.kind, pattern: hit.pattern, field: hit.field, mode: filter.mode, outcome });
    const text = `Username filter: <@${member.id}> matched a ${hit.kind} pattern (\`${hit.pattern}\`, ${hit.field}). ${DESCRIPTION[outcome]}${problem ? ` Reason: ${problem}.` : ''}`;
    await (services.sendSecurityAlert || sendSecurityAlert)(guild, 'join', text, { fallbackChannelId: conf.policy.alertChannelId });
    return { hit, outcome };
  } catch (error) {
    (services.log || log)('warn', 'username_filter_failed', { guildId: member?.guild?.id ?? null, error: shortenError(error) });
    return null;
  }
}
