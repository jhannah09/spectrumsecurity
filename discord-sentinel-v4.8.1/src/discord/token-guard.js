import { findTokenCandidates } from '../core/secrets.js';
export { findTokenCandidates } from '../core/secrets.js';

/** Safe alert wording: never accepts or formats token strings or message content. */
export function formatTokenAlert(alert) {
  const own = alert?.ownTokenExposed === true;
  const deleted = alert?.deleted === true;
  return {
    severity: own ? 'critical' : 'warning',
    message: [
      own ? 'This bot\'s token was exposed. Rotate it immediately in the Discord Developer Portal and update the deployment secret.'
        : 'A possible Discord token was posted. Its owner should rotate the credential if it is real.',
      deleted ? 'The message was deleted.' : 'The message could not be deleted; remove it immediately and check the bot\'s permissions.',
      'Deletion does not revoke a token or undo its exposure. This guard cannot rotate or revoke credentials.',
    ].join(' '),
  };
}

/**
 * Opt-in content-only leak guard. Includes guild bot/webhook messages, skips
 * system messages and DMs. It does not inspect attachments, fetch links, check
 * token validity, or send token material anywhere. Requires GuildMessages and
 * MessageContent intents, plus ManageMessages for deleting other users' posts.
 */
export function createTokenGuard({ ownToken = '', enabled = false, onAlert, log } = {}) {
  if (typeof ownToken !== 'string') throw new TypeError('ownToken must be a string');
  if (typeof enabled !== 'boolean') throw new TypeError('enabled must be a boolean');
  if (onAlert !== undefined && typeof onAlert !== 'function') throw new TypeError('onAlert must be a function');
  if (log !== undefined && typeof log !== 'function') throw new TypeError('log must be a function');

  function safeLog(level, event, fields) {
    try { log?.(level, event, fields); } catch { /* A logger failure cannot suppress the alert. */ }
  }

  async function handleMessage(message) {
    if (!enabled || !message || message.system === true) return null;
    const guildId = message.guildId ?? message.guild?.id;
    if (!guildId || typeof message.content !== 'string') return null;
    const ownTokenExposed = ownToken.length > 0 && message.content.includes(ownToken);
    if (!ownTokenExposed && findTokenCandidates(message.content).length === 0) return null;

    let deleted = false;
    if (message.deletable === true && typeof message.delete === 'function') {
      try {
        await message.delete();
        deleted = true;
      } catch { /* Exceptions may contain the original content; never log them. */ }
    }
    const alert = Object.freeze({
      guildId,
      channelId: message.channelId ?? message.channel?.id ?? null,
      messageId: message.id ?? null,
      authorId: message.author?.id ?? null,
      ownTokenExposed,
      deleted,
    });
    const formatted = formatTokenAlert(alert);
    safeLog(formatted.severity, deleted ? 'token_exposure_message_deleted' : 'token_exposure_message_not_deleted', alert);
    // Always alert on own-token exposure, including deletion failures. Metadata
    // is the entire callback payload: no candidate, content, or exception text.
    try { await onAlert?.(alert); } catch {
      safeLog('error', 'token_exposure_alert_failed', alert);
    }
    return alert;
  }

  return { handleMessage };
}
