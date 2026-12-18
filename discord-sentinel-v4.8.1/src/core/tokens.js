import { createHash, randomBytes, randomUUID } from 'node:crypto';
export function randomToken() { return randomBytes(32).toString('base64url'); }
export function hashToken(text) { return createHash('sha256').update(text).digest('hex'); }
export function sessionId() { return randomUUID(); }
export function isToken(value) { return typeof value === 'string' && /^[\w-]{43}$/.test(value); }
