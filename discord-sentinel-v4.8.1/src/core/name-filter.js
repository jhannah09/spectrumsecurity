/**
 * Join-time username filter (pure; no Discord or database access).
 *
 * Owners configure a mode and two kinds of patterns:
 *  - strict:   matches only whole words (or the whole name once separators are removed),
 *              so "admin" matches "Admin Support" and "a.d.m.i.n" but not "Administrator".
 *  - wildcard: matches anywhere inside the name once separators are removed,
 *              so "scam" also matches "freescam99". This is the one that causes false
 *              positives; /defense namefilter action:test previews a name first.
 *
 * Names are sanitized before comparison so common evasions do not work: compatibility
 * and full-width forms, combining marks (zalgo), zero-width and bidi characters,
 * separators, case, common leetspeak digits and symbols, and a small table of
 * Cyrillic/Greek letters that look like Latin ones. The table is deliberately small and
 * documented, not exhaustive; it reduces bypasses but cannot remove them.
 */
export const NAME_FILTER_MODES = Object.freeze(['off', 'alert', 'quarantine']);
export const MAX_NAME_PATTERNS = 50;
export const MAX_PATTERN_LENGTH = 32;
const MAX_NAME_LENGTH = 64;

const LOOKALIKES = new Map(Object.entries({
  '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i', '|': 'i',
  // Cyrillic
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd',
  // Greek
  'ο': 'o', 'α': 'a', 'ν': 'v', 'ρ': 'p', 'ι': 'i', 'κ': 'k', 'χ': 'x', 'υ': 'u'
}));

const SYMBOL_LOOKALIKES = new Set(['@', '$', '!', '|']);

/**
 * Returns `spaced` (words separated by single spaces) and `compact` (no separators).
 * `symbols: 'letters'` (default, used for patterns) reads @ $ ! | as the letters they
 * imitate; `symbols: 'separate'` reads them as word separators. Names are checked both
 * ways: "Free Nitro!" must keep its word boundary, while "$cam" must still read as scam.
 */
export function sanitizeName(input, { symbols = 'letters' } = {}) {
  const text = String(input ?? '').slice(0, 256).normalize('NFKC').toLowerCase().normalize('NFD')
    .replace(/\p{M}/gu, '').replace(/\p{Cf}/gu, '');
  let mapped = '';
  for (const character of text) {
    if (symbols === 'separate' && SYMBOL_LOOKALIKES.has(character)) { mapped += ' '; continue; }
    mapped += LOOKALIKES.get(character) ?? character;
  }
  const spaced = mapped.replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  return { spaced, compact: spaced.replace(/ /g, '') };
}

/** Normalize one pattern; throws a RangeError/TypeError describing why it is unusable. */
export function normalizePattern(kind, raw) {
  if (kind !== 'strict' && kind !== 'wildcard') throw new TypeError('Pattern kind must be strict or wildcard');
  if (typeof raw !== 'string') throw new TypeError('Pattern must be text');
  // A pattern made only of symbols would otherwise turn into letters ("!!!" -> "iii").
  const realCharacters = [...raw.normalize('NFKC')].filter(character => /[\p{L}\p{N}]/u.test(character)).length;
  if (realCharacters < 2) throw new RangeError('Patterns need at least two letters or digits');
  const { spaced, compact } = sanitizeName(raw);
  if (kind === 'wildcard') {
    if (compact.length < 3 || compact.length > MAX_PATTERN_LENGTH) throw new RangeError(`Wildcard patterns need 3 to ${MAX_PATTERN_LENGTH} letters or digits after cleaning`);
    return compact;
  }
  if (compact.length < 2 || spaced.length > MAX_PATTERN_LENGTH) throw new RangeError(`Strict patterns need 2 to ${MAX_PATTERN_LENGTH} characters after cleaning`);
  return spaced;
}

/** Validate and canonicalize a stored filter. Rejects unknown fields instead of ignoring them. */
export function normalizeNameFilter(value) {
  const input = value ?? { mode: 'off', strict: [], wildcard: [] };
  if (typeof input !== 'object' || Array.isArray(input)) throw new TypeError('usernameFilter must be an object');
  for (const key of Reflect.ownKeys(input)) {
    if (!['mode', 'strict', 'wildcard'].includes(key)) throw new TypeError(`Unknown usernameFilter field: ${String(key)}`);
  }
  if (!NAME_FILTER_MODES.includes(input.mode)) throw new RangeError(`usernameFilter.mode must be one of ${NAME_FILTER_MODES.join(', ')}`);
  const list = (items, kind) => {
    if (items === undefined) return [];
    if (!Array.isArray(items) || items.length > MAX_NAME_PATTERNS) throw new RangeError(`usernameFilter.${kind} must be an array of at most ${MAX_NAME_PATTERNS} patterns`);
    return [...new Set(items.map(item => normalizePattern(kind, item)))].sort();
  };
  const strict = list(input.strict, 'strict'), wildcard = list(input.wildcard, 'wildcard');
  if (strict.length + wildcard.length > MAX_NAME_PATTERNS) throw new RangeError(`usernameFilter holds at most ${MAX_NAME_PATTERNS} patterns in total`);
  return { mode: input.mode, strict, wildcard };
}

/**
 * First match across the supplied name fields, or null. `names` maps a field label
 * (for example username, globalName, displayName) to its text. The result never
 * contains the raw name, only the field label and the stored pattern.
 */
export function matchName(filter, names) {
  if (!filter || filter.mode === 'off') return null;
  for (const [field, value] of Object.entries(names ?? {})) {
    if (typeof value !== 'string' || !value) continue;
    const text = value.slice(0, MAX_NAME_LENGTH);
    for (const form of [sanitizeName(text, { symbols: 'separate' }), sanitizeName(text)]) {
      const { spaced, compact } = form;
      if (!compact) continue;
      for (const pattern of filter.strict) {
        if (compact === pattern.replace(/ /g, '') || ` ${spaced} `.includes(` ${pattern} `)) return { kind: 'strict', pattern, field };
      }
      for (const pattern of filter.wildcard) {
        if (compact.includes(pattern)) return { kind: 'wildcard', pattern, field };
      }
    }
  }
  return null;
}
