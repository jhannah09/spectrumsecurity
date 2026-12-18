const REDACTED = '[REDACTED]';
const MAX_DEPTH = 8;
const MAX_ENTRIES = 100;
const MAX_NODES = 1000;
const SECRET_KEY = /token|secret|password|authorization|cookie|answer|database_?url|connection_?string|private_?key|api_?key|recovery_?keys|keyring|encryption_?key/i;
const ENV_SECRET_KEY = /token|secret|password|database_?url|connection_?string|private_?key|api_?key|recovery_?keys|keyring|encryption_?key/i;

/**
 * Recognize plausible three-segment Discord tokens without contacting Discord.
 * The first segment must canonically encode a 17–22 digit account snowflake.
 * A match is a candidate, not proof that the credential exists or is active.
 */
export function findTokenCandidates(content) {
  if (typeof content !== 'string' || !content) return [];
  const pattern = /(?<![A-Za-z0-9_.-])([A-Za-z0-9_-]{23,30})\.([A-Za-z0-9_-]{6,16})\.([A-Za-z0-9_-]{27,128})(?![A-Za-z0-9_-])/g;
  const candidates = new Set();
  for (const match of content.matchAll(pattern)) {
    const decoded = Buffer.from(match[1], 'base64url').toString('utf8');
    if (/^[1-9]\d{16,21}$/.test(decoded)
        && Buffer.from(decoded, 'utf8').toString('base64url') === match[1]) candidates.add(match[0]);
  }
  return [...candidates];
}

/**
 * Return a JSON-safe copy with explicit/configured secrets and likely credentials
 * removed. Never invoke object getters. Errors include their non-enumerable
 * message, stack, and cause; cycles and excessive nesting are bounded.
 */
export function redactSecrets(value, explicitSecrets = []) {
  const configured = Object.entries(process.env)
    .filter(([key, secret]) => ENV_SECRET_KEY.test(key) && typeof secret === 'string' && secret.length)
    .map(([, secret]) => secret);
  const secrets = [...new Set([
    ...(Array.isArray(explicitSecrets) ? explicitSecrets : []), ...configured,
  ].filter(secret => typeof secret === 'string' && secret.length))].sort((a, b) => b.length - a.length);
  const seen = new WeakSet();
  let nodes = 0;

  function redactString(text) {
    let safe = text;
    for (const secret of secrets) safe = safe.split(secret).join(REDACTED);
    for (const candidate of findTokenCandidates(safe)) safe = safe.split(candidate).join(REDACTED);
    safe = safe.replace(/\bmfa\.[A-Za-z0-9_-]{20,200}\b/g, REDACTED)
      .replace(/\b(Bearer|Bot)\s+[^\s"'<>]+/gi, '$1 [REDACTED]');
    return safe.length > 20_000 ? `${safe.slice(0, 20_000)}[Truncated]` : safe;
  }

  function copy(input, depth) {
    if (typeof input === 'string') return redactString(input);
    if (input === null || typeof input === 'boolean') return input;
    if (typeof input === 'number') return Number.isFinite(input) ? input : String(input);
    if (typeof input === 'bigint') return redactString(input.toString());
    if (input === undefined) return null;
    if (typeof input !== 'object') return `[${typeof input}]`;
    if (seen.has(input)) return '[Circular]';
    if (depth >= MAX_DEPTH || ++nodes > MAX_NODES) return '[Truncated]';
    seen.add(input);

    let descriptors;
    let isError;
    let isArray;
    try {
      descriptors = Object.getOwnPropertyDescriptors(input);
      isError = input instanceof Error;
      isArray = Array.isArray(input);
    } catch {
      return '[Unserializable]';
    }
    if (isArray) {
      const length = Math.min(descriptors.length?.value ?? 0, MAX_ENTRIES);
      const output = [];
      for (let index = 0; index < length; index++) {
        const descriptor = descriptors[index];
        output.push(descriptor && Object.hasOwn(descriptor, 'value')
          ? copy(descriptor.value, depth + 1) : '[Accessor or empty]');
      }
      if ((descriptors.length?.value ?? 0) > MAX_ENTRIES) output.push('[Truncated]');
      return output;
    }

    const output = {};
    if (isError) output.name = 'Error';
    let entries = 0;
    for (const [key, descriptor] of Object.entries(descriptors)) {
      if (!descriptor.enumerable && !(isError && ['name', 'message', 'stack', 'cause'].includes(key))) continue;
      if (++entries > MAX_ENTRIES) {
        output.truncated = '[Truncated]';
        break;
      }
      const safeKey = redactString(key);
      const safeValue = !Object.hasOwn(descriptor, 'value') ? '[Accessor]'
        : SECRET_KEY.test(key) && typeof descriptor.value !== 'boolean' ? REDACTED
          : copy(descriptor.value, depth + 1);
      // defineProperty handles keys such as __proto__ without mutating prototypes.
      Object.defineProperty(output, safeKey, { value: safeValue, enumerable: true, configurable: true, writable: true });
    }
    return output;
  }

  return copy(value, 0);
}
