import { normalizeNameFilter } from './name-filter.js';
/**
 * Pure, replayable detection rules. Times are Unix milliseconds. Detection does
 * not authorize an action: the Discord adapter must still check mode, trust,
 * permissions, hierarchy, deduplication, and the incident action budget.
 */
export const DEFAULT_POLICY = Object.freeze({
  version: 1,
  mode: 'observe',
  windowSeconds: 60,
  joinThreshold: 12,
  youngAccountDays: 7,
  youngRatio: 0.6,
  nukeScore: 10,
  guildNukeScore: 25,
  banAttackingBots: true,
  banUserAttackers: false,
  alertChannelId: null,
  // Owner-managed accounts (bots or people) that legitimately perform bursts of
  // destructive-looking actions, for example ticket or role-management bots.
  // A trusted actor is not exempt: it must reach the much higher trustedNukeScore
  // before an actor finding exists, and its events never count toward the
  // guild-wide burst. Spectrum Security's own identity can never be trusted.
  trustedActorIds: Object.freeze([]),
  trustedNukeScore: 100,
  // Join-time username filter (see core/name-filter.js). Off by default.
  usernameFilter: Object.freeze({ mode: 'off', strict: Object.freeze([]), wildcard: Object.freeze([]) }),
});
export const MAX_TRUSTED_ACTORS = 25;

const WEIGHTS = Object.freeze({
  channel_create: 3,
  channel_delete: 5,
  role_delete: 5,
  member_ban: 3,
  member_kick: 2,
  webhook_create: 2, webhook_update: 2, integration_create: 3, channel_update: 1, role_update: 1,
  bot_add: 3,
  privilege_grant: 6,
  permission_overwrite: 6,
  gate_overwrite_removed: 9,
  bot_message_spam: 6,
  // v4.5 coverage: lower-weight destructive signals that legitimate cleanup can
  // also produce, so they only matter in combination or at high volume.
  role_create: 1,
  webhook_delete: 2,
  emoji_delete: 1,
  sticker_delete: 1,
  guild_update: 1,
  member_prune: 6,
});
const KINDS = new Set(['member_join', ...Object.keys(WEIGHTS)]);
const BOUNDS = Object.freeze({
  windowSeconds: [5, 3600],
  joinThreshold: [3, 1000],
  youngAccountDays: [1, 365],
  nukeScore: [2, 1000],
  guildNukeScore: [2, 5000],
  trustedNukeScore: [10, 10000],
});

/** Accept partial JSON policy overrides, reject unknown or malformed fields. */
export function validatePolicy(input = {}) {
  if (!isPlainObject(input)) throw new TypeError('Policy must be a plain object');
  for (const key of Reflect.ownKeys(input)) {
    if (typeof key !== 'string' || !Object.hasOwn(DEFAULT_POLICY, key)) {
      throw new TypeError(`Unknown policy setting: ${String(key)}`);
    }
    if (!Object.hasOwn(Object.getOwnPropertyDescriptor(input, key), 'value')) {
      throw new TypeError(`Policy setting must be a data value: ${key}`);
    }
  }
  const policy = { ...DEFAULT_POLICY, ...input };
  if (policy.version !== 1) throw new RangeError('Unsupported policy version');
  if (!['observe', 'enforce'].includes(policy.mode)) {
    throw new TypeError('mode must be observe or enforce');
  }
  if(typeof policy.banAttackingBots!=='boolean')throw new TypeError('banAttackingBots must be a boolean');
  if(typeof policy.banUserAttackers!=='boolean')throw new TypeError('banUserAttackers must be a boolean');
  for (const [key, [min, max]] of Object.entries(BOUNDS)) {
    if (!Number.isSafeInteger(policy[key]) || policy[key] < min || policy[key] > max) {
      throw new RangeError(`${key} must be an integer from ${min} to ${max}`);
    }
  }
  if (typeof policy.youngRatio !== 'number' || !Number.isFinite(policy.youngRatio)
      || policy.youngRatio < 0.1 || policy.youngRatio > 1) {
    throw new RangeError('youngRatio must be a number from 0.1 to 1');
  }
  policy.trustedActorIds = normalizeTrustedActors(policy.trustedActorIds);
  policy.usernameFilter = normalizeNameFilter(policy.usernameFilter);
  if (policy.alertChannelId !== null
      && (typeof policy.alertChannelId !== 'string' || !/^[1-9]\d{16,19}$/.test(policy.alertChannelId))) {
    throw new TypeError('alertChannelId must be null or a Discord snowflake string');
  }
  return policy;
}

export function maxWindowMs(policy = DEFAULT_POLICY) {
  return validatePolicy(policy).windowSeconds * 1000;
}

/**
 * Evaluate a snapshot ending at evaluationTime (defaults to current.occurredAt).
 * A receive-time clock lets delayed audit entries use newer received evidence.
 * Malformed current events or evaluation clocks throw; malformed, future, stale,
 * or cross-guild evidence never contributes. A stale/future current event cannot
 * trigger a finding, even when other evidence remains inside the window.
 * An exact window boundary is included. Replayed IDs count once; the supplied
 * current event is authoritative if the evidence contains the same ID.
 */
export function evaluateDefense(events, current, policy = DEFAULT_POLICY, evaluationTime = current?.occurredAt) {
  const settings = validatePolicy(policy);
  if (!Array.isArray(events)) throw new TypeError('events must be an array');
  if (!validEvent(current)) throw new TypeError('current must be a normalized defense event');
  if (!Number.isSafeInteger(evaluationTime) || evaluationTime < 0) {
    throw new TypeError('evaluationTime must be a nonnegative safe integer timestamp');
  }
  const windowMs = settings.windowSeconds * 1000;
  const earliest = evaluationTime - windowMs;
  if (current.occurredAt < earliest || current.occurredAt > evaluationTime) return [];
  const seen = new Set();
  const evidence = [];
  for (const event of [current, ...events]) {
    if (!validEvent(event) || event.guildId !== current.guildId
        || event.occurredAt < earliest || event.occurredAt > evaluationTime
        || seen.has(event.id)) continue;
    seen.add(event.id);
    evidence.push(event);
  }

  if (current.kind === 'member_join') {
    // Count a member once even if it repeatedly leaves and rejoins. An unknown
    // account age contributes to total joins, never to the young-account count.
    const members = new Map();
    for (const event of evidence) {
      if (event.kind !== 'member_join' || !validId(event.targetId)) continue;
      const previous = members.get(event.targetId);
      if (!previous || event.occurredAt > previous.occurredAt) members.set(event.targetId, event);
    }
    const joins = [...members.values()];
    const young = joins.filter(event => event.details?.young === true).length;
    const ratio = joins.length ? young / joins.length : 0;
    if (joins.length < settings.joinThreshold || ratio < settings.youngRatio) return [];
    return [{
      ruleId: 'raid.join-cohort',
      kind: 'raid',
      actorId: null,
      score: joins.length,
      reasons: [
        `${joins.length} distinct members joined within ${settings.windowSeconds}s (threshold ${settings.joinThreshold})`,
        `${young}/${joins.length} accounts are younger than ${settings.youngAccountDays} days (minimum ratio ${settings.youngRatio})`,
        'Cohort evidence does not identify an individual attacker',
      ],
    }];
  }

  const findings = [];
  const audit = evidence.filter(event => Object.hasOwn(WEIGHTS, event.kind));
  const trusted = new Set(settings.trustedActorIds);
  // Spectrum Security's own identity is never trusted, even if a hand-edited policy lists
  // it: a stolen copy of this bot's token must stay detectable.
  const isTrusted = event => validId(event.actorId) && trusted.has(event.actorId) && event.details?.selfExecutor !== true;
  // Only the current event's confirmed executor can receive an actor finding.
  // Previous actors are not accused in response to an unrelated incoming event.
  if (validId(current.actorId)) {
    const attributed = audit.filter(event => event.actorId === current.actorId);
    const score = totalWeight(attributed);
    const actorTrusted = isTrusted(current);
    const needed = actorTrusted ? Math.max(settings.trustedNukeScore, settings.nukeScore) : settings.nukeScore;
    if (attributed.length >= 2 && score >= needed) {
      findings.push({
        ruleId: 'nuke.actor-burst', kind: 'nuke', actorId: current.actorId, score,
        reasons: [
          `${attributed.length} distinct action signals attributed to this executor within ${settings.windowSeconds}s`,
          `Weighted action score ${score} meets threshold ${needed}${actorTrusted ? ' (raised for an owner-trusted account)' : ''}`,
          ...(actorTrusted ? ['This account is on the trusted list but exceeded its raised threshold; treat a compromised trusted account as an attacker'] : []),
        ],
      });
    }
  }
  // Trusted accounts are scored only against their own raised threshold, so a
  // ticket bot closing several tickets cannot trip the guild-wide aggregate.
  const guildAudit = audit.filter(event => !isTrusted(event));
  const score = totalWeight(guildAudit);
  if (guildAudit.length >= 3 && score >= settings.guildNukeScore) {
    findings.push({
      ruleId: 'nuke.guild-burst', kind: 'nuke', actorId: null, score,
      reasons: [
        `${guildAudit.length} distinct action signals across the guild within ${settings.windowSeconds}s`,
        `Weighted action score ${score} meets guild threshold ${settings.guildNukeScore}`,
        'Guild-wide evidence authorizes an alert or verification hold, not an inferred actor sanction',
      ],
    });
  }
  return findings;
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object'
    && [Object.prototype, null].includes(Object.getPrototypeOf(value));
}

const SNOWFLAKE = /^[1-9]\d{16,19}$/;

/** Return a sorted, de-duplicated copy. Malformed lists are rejected, never coerced. */
function normalizeTrustedActors(value) {
  if (!Array.isArray(value) || value.length > MAX_TRUSTED_ACTORS) {
    throw new RangeError(`trustedActorIds must be an array of at most ${MAX_TRUSTED_ACTORS} Discord snowflakes`);
  }
  const ids = new Set();
  for (const id of value) {
    if (typeof id !== 'string' || !SNOWFLAKE.test(id)) throw new TypeError('trustedActorIds must contain only Discord snowflake strings');
    ids.add(id);
  }
  return [...ids].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : BigInt(a) > BigInt(b) ? 1 : 0));
}

/** Score an owner-trusted actor must reach before it is treated as an attacker. */
export function trustedThreshold(policy) {
  const settings = validatePolicy(policy);
  return Math.max(settings.trustedNukeScore, settings.nukeScore);
}

/**
 * True when the actor is owner-trusted and the given score has NOT reached the
 * raised trusted threshold. Tolerates partial policies (missing list = untrusted).
 * A missing/non-numeric score fails closed for a trusted actor.
 */
export function isTrustedBelowThreshold(policy, actorId, score) {
  if (!policy || !Array.isArray(policy.trustedActorIds) || !policy.trustedActorIds.includes(actorId)) return false;
  const needed = Math.max(Number(policy.trustedNukeScore) || 0, Number(policy.nukeScore) || 0);
  return !(Number.isFinite(Number(score)) && Number(score) >= needed);
}

function validId(value) {
  return typeof value === 'string' && value.length > 0 && value.length <= 100;
}

function validEvent(event) {
  return isPlainObject(event) && validId(event.id) && validId(event.guildId)
    && (event.actorId === null || validId(event.actorId))
    && (event.targetId === null || validId(event.targetId))
    && KINDS.has(event.kind)
    && Number.isSafeInteger(event.occurredAt) && event.occurredAt >= 0
    && isPlainObject(event.details);
}

function totalWeight(events) {
  return events.reduce((score, event) => score + WEIGHTS[event.kind], 0);
}
