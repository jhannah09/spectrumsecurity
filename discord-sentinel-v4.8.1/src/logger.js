import { redactSecrets } from './core/secrets.js';

// Traverse only the getter-free, bounded, JSON-safe copy produced by
// redactSecrets. OAuth values can be secrets even when not known at startup.
const redactQuery = value => value.replace(/([?&](?:ticket|state|code|access_token|refresh_token|nonce)=)[^\s&#"'<>]+/gi,'$1[REDACTED]');
function redactQueries(value) {
  if (typeof value === 'string') return redactQuery(value);
  if (Array.isArray(value)) return value.map(redactQueries);
  if (value && typeof value === 'object') {
    for (const key of Object.keys(value)) value[key] = /^(?:ticket|state|code|nonce|session)$/i.test(key)
      && typeof value[key] !== 'boolean' ? '[REDACTED]' : redactQueries(value[key]);
  }
  return value;
}
export function sanitizeText(value) {
  const safe = redactSecrets(value);
  return redactQuery(typeof safe === 'string' ? safe : typeof value === 'object' ? '[Object]' : String(safe));
}
export function log(level,event,fields={}) {
  const safe = redactQueries(redactSecrets(fields));
  console.log(JSON.stringify({timestamp:new Date().toISOString(),...safe,level:sanitizeText(level),event:sanitizeText(event)}));
}
