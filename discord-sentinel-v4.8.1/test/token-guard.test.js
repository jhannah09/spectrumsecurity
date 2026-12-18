import test from 'node:test';
import assert from 'node:assert/strict';
import { findTokenCandidates, redactSecrets } from '../src/core/secrets.js';
import { createTokenGuard, formatTokenAlert } from '../src/discord/token-guard.js';

const ACCOUNT = '123456789012345678';
const TOKEN = `${Buffer.from(ACCOUNT).toString('base64url')}.AbCd12.${'x'.repeat(38)}`;
const OTHER = `${Buffer.from('223456789012345678').toString('base64url')}.AbCd12.${'y'.repeat(27)}`;
function message(content = TOKEN, overrides = {}) {
  return { id: 'message-id', guildId: 'guild-id', channelId: 'channel-id', author: { id: 'author-id', bot: false },
    content, system: false, deletable: true, delete: async () => {}, ...overrides };
}

test('scanner finds unique plausible Discord token candidates with canonical account segment', () => {
  assert.deepEqual(findTokenCandidates(`Posted: \`${TOKEN}\` ${TOKEN} ${OTHER}.`), [TOKEN, OTHER]);
  assert.deepEqual(findTokenCandidates(null), []);
  const maxId = `${Buffer.from('1234567890123456789012').toString('base64url')}.abcdef.${'z'.repeat(128)}`;
  assert.deepEqual(findTokenCandidates(maxId), [maxId]);
});

test('scanner excludes JWTs, ordinary dotted text, malformed segments, and excessive lengths', () => {
  for (const text of [
    'this.is.a.sentence',
    `${Buffer.from('{"alg":"HS256"}').toString('base64url')}.abcdef.${'x'.repeat(38)}`,
    `${Buffer.from('not-a-discord-account').toString('base64url')}.abcdef.${'x'.repeat(38)}`,
    `${Buffer.from('1234567890123456').toString('base64url')}.abcdef.${'x'.repeat(38)}`,
    `${Buffer.from('12345678901234567890123').toString('base64url')}.abcdef.${'x'.repeat(38)}`,
    `${Buffer.from(ACCOUNT).toString('base64url')}.short.${'x'.repeat(38)}`,
    `${Buffer.from(ACCOUNT).toString('base64url')}.abcdef.${'x'.repeat(26)}`,
    `${TOKEN}${'x'.repeat(200)}`,
    `prefix${TOKEN}`,
  ]) assert.deepEqual(findTokenCandidates(text), [], text);
});

test('redaction removes token candidates, nested secret fields, explicit secrets, and env secrets', () => {
  const old = process.env.TOKEN_GUARD_TEST_SECRET;
  process.env.TOKEN_GUARD_TEST_SECRET = 'configured-private-value';
  try {
    const value = { note: `oops ${TOKEN}`, nested: [{ password: 'never-print', normal: 'explicit-private-value configured-private-value' }],
      ownTokenExposed: true, header: 'Bearer not-a-pattern-token' };
    const safe = redactSecrets(value, ['explicit-private-value']);
    const serialized = JSON.stringify(safe);
    for (const secret of [TOKEN, 'never-print', 'explicit-private-value', 'configured-private-value', 'not-a-pattern-token']) {
      assert.equal(serialized.includes(secret), false);
    }
    assert.equal(safe.ownTokenExposed, true);
    assert.equal(value.note.includes(TOKEN), true);
  } finally {
    if (old === undefined) delete process.env.TOKEN_GUARD_TEST_SECRET;
    else process.env.TOKEN_GUARD_TEST_SECRET = old;
  }
});

test('redaction supports non-enumerable Error.message, stack, and nested causes', () => {
  const error = new Error(`request failed using ${TOKEN}`, { cause: new Error('explicit-private') });
  error.context = { credential: 'explicit-private' };
  const safe = redactSecrets(error, ['explicit-private']);
  assert.match(safe.message, /\[REDACTED\]/);
  // Node may expose a lazily computed stack accessor; it is deliberately not
  // invoked, because arbitrary logging objects can install hostile getters.
  assert.match(safe.stack, /\[(REDACTED|Accessor)\]/);
  assert.equal(JSON.stringify(safe).includes(TOKEN), false);
  assert.equal(JSON.stringify(safe).includes('explicit-private'), false);
  assert.match(safe.cause.message, /\[REDACTED\]/);
});

test('redaction bounds cycles/depth and does not invoke getters or mutate prototypes', () => {
  const value = { big: 123n, get danger() { throw new Error('getter invoked'); } };
  value.circular = value;
  value.deep = { a: { b: { c: { d: { e: { f: { g: { secret: TOKEN } } } } } } } };
  const safe = redactSecrets(value);
  assert.equal(safe.circular, '[Circular]');
  assert.equal(safe.danger, '[Accessor]');
  assert.equal(safe.big, '123');
  assert.equal(JSON.stringify(safe).includes(TOKEN), false);
  const unusual = redactSecrets(JSON.parse('{"__proto__":{"polluted":true}}'));
  assert.equal(Object.getPrototypeOf(unusual), Object.prototype);
  assert.equal({}.polluted, undefined);
});

test('disabled guard and DMs/system messages cause no scans, deletions, or alerts', async () => {
  const alerts = [];
  let deletes = 0;
  const msg = message(TOKEN, { delete: async () => { deletes++; } });
  assert.equal(await createTokenGuard({ ownToken: TOKEN, onAlert: alert => alerts.push(alert) }).handleMessage(msg), null);
  const guard = createTokenGuard({ ownToken: TOKEN, enabled: true, onAlert: alert => alerts.push(alert) });
  assert.equal(await guard.handleMessage({ ...msg, guildId: null }), null);
  assert.equal(await guard.handleMessage({ ...msg, system: true }), null);
  assert.equal(deletes, 0);
  assert.deepEqual(alerts, []);
});

test('enabled guard deletes a token leak and emits only six safe metadata fields', async () => {
  const alerts = [];
  const logs = [];
  let deleted = false;
  const guard = createTokenGuard({ ownToken: TOKEN, enabled: true,
    onAlert: alert => alerts.push(alert), log: (...args) => logs.push(args) });
  const result = await guard.handleMessage(message(`Leak: ${TOKEN}`, { delete: async () => { deleted = true; } }));
  assert.equal(deleted, true);
  assert.deepEqual(result, { guildId: 'guild-id', channelId: 'channel-id', messageId: 'message-id',
    authorId: 'author-id', ownTokenExposed: true, deleted: true });
  assert.deepEqual(alerts, [result]);
  assert.equal(JSON.stringify({ alerts, logs }).includes(TOKEN), false);
  assert.equal(JSON.stringify({ alerts, logs }).includes('Leak:'), false);
  assert.equal(logs[0][0], 'critical');
});

test('own token exact substring detection works even when it is outside known formats', async () => {
  const privateToken = 'future-format!private-key';
  assert.deepEqual(findTokenCandidates(privateToken), []);
  const guard = createTokenGuard({ ownToken: privateToken, enabled: true });
  const result = await guard.handleMessage(message(`prefix ${privateToken} suffix`));
  assert.equal(result.ownTokenExposed, true);
  const formatted = formatTokenAlert(result);
  assert.equal(formatted.severity, 'critical');
  assert.match(formatted.message, /Rotate it immediately/);
  assert.match(formatted.message, /does not revoke/);
  assert.equal(formatted.message.includes(privateToken), false);
});

test('guard includes bot and webhook messages and ignores ordinary content/attachments', async () => {
  const guard = createTokenGuard({ ownToken: TOKEN, enabled: true });
  assert.equal((await guard.handleMessage(message(TOKEN, { author: { id: 'bot-id', bot: true } }))).ownTokenExposed, true);
  assert.equal((await guard.handleMessage(message(OTHER, { webhookId: 'webhook-id' }))).ownTokenExposed, false);
  assert.equal(await guard.handleMessage(message('hello', { attachments: [{ name: TOKEN }] })), null);
});

test('deletion failures still alert critically without logging sensitive exception text', async () => {
  const alerts = [];
  const logs = [];
  const guard = createTokenGuard({ ownToken: TOKEN, enabled: true,
    onAlert: alert => alerts.push(alert), log: (...args) => logs.push(args) });
  const result = await guard.handleMessage(message(TOKEN, { delete: async () => { throw new Error(`request ${TOKEN}`); } }));
  assert.equal(result.deleted, false);
  assert.equal(alerts.length, 1);
  assert.equal(formatTokenAlert(result).severity, 'critical');
  assert.match(formatTokenAlert(result).message, /could not be deleted/);
  assert.equal(JSON.stringify(logs).includes(TOKEN), false);
});

test('undeletable messages warn and callback failures cannot expose token material', async () => {
  const logs = [];
  const guard = createTokenGuard({ enabled: true, onAlert: async () => { throw new Error(OTHER); },
    log: (...args) => logs.push(args) });
  const result = await guard.handleMessage(message(OTHER, { deletable: false, delete: () => assert.fail('must not delete') }));
  assert.equal(result.deleted, false);
  assert.equal(formatTokenAlert(result).severity, 'warning');
  assert.equal(logs.length, 2);
  assert.equal(JSON.stringify(logs).includes(OTHER), false);
});

test('logger failures cannot suppress own-token alerts and enabled must be boolean', async () => {
  let alerted = false;
  const guard = createTokenGuard({ ownToken: TOKEN, enabled: true,
    log: () => { throw new Error('logger failed'); }, onAlert: () => { alerted = true; } });
  await guard.handleMessage(message());
  assert.equal(alerted, true);
  assert.throws(() => createTokenGuard({ enabled: 'false' }), /boolean/);
  assert.throws(() => createTokenGuard({ ownToken: 123 }), /string/);
});
