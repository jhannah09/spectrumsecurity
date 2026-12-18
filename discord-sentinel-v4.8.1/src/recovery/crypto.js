import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { constants, openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { gzipSync, gunzipSync } from 'node:zlib';
import { canonicalJson } from './schema.js';

const MAX_PLAINTEXT = 8 * 1024 * 1024;
const MAX_CIPHERTEXT = 12 * 1024 * 1024;
const MAX_KEY_FILE = 64 * 1024;
const MAX_KEYS = 32;
const KEY_ID = /^[A-Za-z0-9_-]{1,32}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const SNOWFLAKE = /^[1-9]\d{15,21}$/;
const own = (value, key) => Object.hasOwn(value, key);

function record(value, allowed, required = allowed) {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      ![Object.prototype, null].includes(Object.getPrototypeOf(value))) throw new Error('Invalid record');
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Reflect.ownKeys(descriptors);
  if (keys.some(key => typeof key !== 'string' || !allowed.includes(key) || !own(descriptors[key], 'value')) ||
      required.some(key => !own(descriptors, key))) throw new Error('Invalid record fields');
  return value;
}
function id(value) {
  if (typeof value !== 'string' || !KEY_ID.test(value) || ['__proto__','prototype','constructor'].includes(value))
    throw new Error('Invalid key identifier');
  return value;
}
function decode(value, bytes, limit = bytes) {
  if (typeof value !== 'string' || value.length > Math.ceil(limit / 3) * 4 ||
      value.length % 4 || /[^A-Za-z0-9+/=]/.test(value))
    throw new Error('Invalid encoding');
  const padding=value.indexOf('=');
  if(padding!==-1 && (padding<value.length-2 || !['=','=='].includes(value.slice(padding)))) throw new Error('Invalid padding');
  const result = Buffer.from(value, 'base64');
  if ((bytes !== null && result.length !== bytes) || result.length > limit || result.toString('base64') !== value)
    throw new Error('Invalid encoded length');
  return result;
}
function context(value) {
  record(value, ['purpose','guildId','id']);
  if (!['snapshot','plan'].includes(value.purpose) || typeof value.guildId !== 'string' || !SNOWFLAKE.test(value.guildId) ||
      typeof value.id !== 'string' || !UUID.test(value.id)) throw new Error('Invalid recovery context');
  return { purpose:value.purpose, guildId:value.guildId, id:value.id };
}
function material(keyring) {
  record(keyring, ['activeKeyId','keys']);
  const activeKeyId = id(keyring.activeKeyId);
  let entries;
  if (keyring.keys instanceof Map) entries = [...keyring.keys.entries()];
  else {
    if (!keyring.keys || typeof keyring.keys !== 'object' || Array.isArray(keyring.keys) ||
        ![Object.prototype,null].includes(Object.getPrototypeOf(keyring.keys))) throw new Error('Invalid keys');
    const descriptors = Object.getOwnPropertyDescriptors(keyring.keys);
    if (Reflect.ownKeys(descriptors).some(key => typeof key !== 'string' || !own(descriptors[key], 'value')))
      throw new Error('Invalid key values');
    entries = Object.entries(descriptors).map(([key, descriptor]) => [key, descriptor.value]);
  }
  if (!entries.length || entries.length > MAX_KEYS) throw new Error('Invalid key count');
  const keys = new Map();
  for (const [keyId, value] of entries) {
    id(keyId);
    const key = Buffer.isBuffer(value) ? Buffer.from(value) : decode(value, 32);
    if (key.length !== 32 || keys.has(keyId)) throw new Error('Invalid recovery key');
    keys.set(keyId, key);
  }
  if (!keys.has(activeKeyId)) throw new Error('Active recovery key missing');
  return { activeKeyId, keys };
}
/**
 * Why key configuration was rejected. Codes map to fixed sentences below; nothing from
 * the key text, JSON, or file path is ever carried into a message.
 */
class KeyConfigProblem extends Error { constructor(code) { super(code); this.code = code; } }
const fail = code => { throw new KeyConfigProblem(code); };
export const RECOVERY_KEY_PROBLEMS = Object.freeze({
  source_none: 'neither RECOVERY_KEYS_JSON nor RECOVERY_KEY_FILE is set; set exactly one',
  source_both: 'both RECOVERY_KEYS_JSON and RECOVERY_KEY_FILE are set; set exactly one',
  file_path: 'RECOVERY_KEY_FILE is not a usable path',
  file_missing: 'no file exists at the RECOVERY_KEY_FILE path',
  file_denied: 'the key file exists but this process is not allowed to read it',
  file_symlink: 'the key file path is a symbolic link, which is refused',
  file_unreadable: 'the key file could not be opened',
  file_not_regular: 'the key file path is not a regular file',
  file_empty: 'the key file is empty',
  file_too_large: 'the key file is larger than 64 KiB',
  file_permissions: 'the key file can be read by other users; restrict it to its owner (chmod 600)',
  file_encoding: 'the key file is not valid UTF-8 text',
  too_large: 'the key configuration is larger than 64 KiB',
  json: 'the key configuration is not valid JSON',
  structure: 'the key configuration must be exactly {"activeKeyId":"v1","keys":{"v1":"<base64 of 32 random bytes>"}}',
  key_id: 'a key ID is invalid (1 to 32 letters, digits, underscores or hyphens)',
  key_count: 'the keyring must hold between 1 and 32 keys',
  key_format: 'every key must be base64 text of exactly 32 bytes, and key IDs must be unique',
  active_missing: 'activeKeyId does not name one of the keys',
  unknown: 'the key configuration could not be read'
});
const OPEN_PROBLEMS = { ENOENT: 'file_missing', ENOTDIR: 'file_missing', EACCES: 'file_denied', EPERM: 'file_denied', ELOOP: 'file_symlink' };
const MATERIAL_PROBLEMS = new Map([
  ['Invalid record', 'structure'], ['Invalid record fields', 'structure'], ['Invalid keys', 'structure'], ['Invalid key values', 'structure'],
  ['Invalid key identifier', 'key_id'], ['Invalid key count', 'key_count'], ['Invalid encoding', 'key_format'], ['Invalid padding', 'key_format'],
  ['Invalid encoded length', 'key_format'], ['Invalid recovery key', 'key_format'], ['Active recovery key missing', 'active_missing']
]);

function keyFile(path) {
  if (typeof path !== 'string' || !path.trim() || path.length > 4096 || path.includes('\0')) fail('file_path');
  let fd;
  try {
    try { fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW || 0)); }
    catch (error) { fail(OPEN_PROBLEMS[error?.code] ?? 'file_unreadable'); }
    const stat = fstatSync(fd);
    if (!stat.isFile()) fail('file_not_regular');
    if (stat.size < 1) fail('file_empty');
    if (stat.size > MAX_KEY_FILE) fail('file_too_large');
    if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) fail('file_permissions');
    // A bounded read also covers a file that grows after fstat.
    const buffer = Buffer.alloc(MAX_KEY_FILE + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (!count) break;
      length += count;
    }
    if (length > MAX_KEY_FILE) fail('file_too_large');
    try { return new TextDecoder('utf-8', { fatal:true }).decode(buffer.subarray(0, length)); }
    catch { fail('file_encoding'); }
  } finally { if (fd !== undefined) closeSync(fd); }
}

function readKeyring(env) {
  const json = env.RECOVERY_KEYS_JSON;
  const file = env.RECOVERY_KEY_FILE;
  const hasJson = typeof json === 'string' && json.trim().length > 0;
  const hasFile = typeof file === 'string' && file.trim().length > 0;
  if (hasJson && hasFile) fail('source_both');
  if (!hasJson && !hasFile) fail('source_none');
  const raw = hasJson ? json : keyFile(file);
  if (Buffer.byteLength(raw, 'utf8') > MAX_KEY_FILE) fail('too_large');
  let parsed;
  try { parsed = JSON.parse(raw); } catch { fail('json'); }
  try { return material(parsed); } catch (error) { fail(MATERIAL_PROBLEMS.get(error?.message) ?? 'structure'); }
}

/** Load an operator-supplied keyring. Keep old key IDs available for old backups.
 * The error is deliberately opaque; use recoveryKeyProblem() to explain it to the operator. */
export function loadRecoveryKeys(env = process.env) {
  try { return readKeyring(env); } catch { throw new Error('Recovery key configuration is invalid'); }
}

/** A fixed-vocabulary explanation of why the key configuration is unusable, or null when
 * it is valid. Safe to log: it never contains key text, JSON fragments or file paths. */
export function recoveryKeyProblem(env = process.env) {
  try { readKeyring(env); return null; }
  catch (error) { return RECOVERY_KEY_PROBLEMS[error instanceof KeyConfigProblem ? error.code : 'unknown'] ?? RECOVERY_KEY_PROBLEMS.unknown; }
}
function aad(envelope) {
  return Buffer.from(canonicalJson({ version:envelope.version, algorithm:envelope.algorithm,
    keyId:envelope.keyId, sha256:envelope.sha256, context:envelope.context }), 'utf8');
}

/** Encrypt compressed canonical JSON; IDs and purpose are authenticated as AAD. */
export function sealRecovery(value, expectedContext, keyring) {
  try {
    const binding = context(expectedContext);
    const { activeKeyId, keys } = material(keyring);
    const plain = Buffer.from(canonicalJson(value), 'utf8');
    if (!plain.length || plain.length > MAX_PLAINTEXT) throw new Error('Recovery payload too large');
    const compressed = gzipSync(plain);
    if (compressed.length > MAX_CIPHERTEXT) throw new Error('Recovery ciphertext too large');
    const envelope = { version:1, algorithm:'AES-256-GCM', keyId:activeKeyId,
      nonce:randomBytes(12).toString('base64'), tag:'', ciphertext:'',
      sha256:createHash('sha256').update(plain).digest('hex'), context:binding };
    const cipher = createCipheriv('aes-256-gcm', keys.get(activeKeyId), Buffer.from(envelope.nonce, 'base64'));
    cipher.setAAD(aad(envelope));
    envelope.ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]).toString('base64');
    envelope.tag = cipher.getAuthTag().toString('base64');
    return envelope;
  } catch { throw new Error('Recovery encryption failed'); }
}

/** Return only authenticated JSON. No plaintext is exposed on any failure. */
export function openRecovery(envelope, expectedContext, keyring) {
  try {
    record(envelope, ['version','algorithm','keyId','nonce','tag','ciphertext','sha256','context']);
    if (envelope.version !== 1 || envelope.algorithm !== 'AES-256-GCM' ||
        typeof envelope.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(envelope.sha256)) throw new Error('Invalid envelope');
    const binding = context(expectedContext);
    const actual = context(envelope.context);
    if (canonicalJson(actual) !== canonicalJson(binding)) throw new Error('Recovery context mismatch');
    const { keys } = material(keyring);
    const key = keys.get(id(envelope.keyId));
    if (!key) throw new Error('Recovery key is unavailable');
    const nonce = decode(envelope.nonce, 12), tag = decode(envelope.tag, 16);
    const encrypted = decode(envelope.ciphertext, null, MAX_CIPHERTEXT);
    if (!encrypted.length) throw new Error('Empty ciphertext');
    const decipher = createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAAD(aad({ ...envelope, context:actual }));
    decipher.setAuthTag(tag);
    const compressed = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    const plain = gunzipSync(compressed, { maxOutputLength:MAX_PLAINTEXT });
    const digest = createHash('sha256').update(plain).digest();
    if (!timingSafeEqual(digest, Buffer.from(envelope.sha256, 'hex'))) throw new Error('Payload fingerprint mismatch');
    const text = new TextDecoder('utf-8', { fatal:true }).decode(plain);
    const value = JSON.parse(text);
    if (canonicalJson(value) !== text) throw new Error('Noncanonical recovery JSON');
    return value;
  } catch { throw new Error('Recovery data could not be authenticated'); }
}
