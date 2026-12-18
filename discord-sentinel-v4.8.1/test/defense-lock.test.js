import test from 'node:test';
import assert from 'node:assert/strict';
import { createGuildLock } from '../src/defense-lock.js';

const GUILD = '123456789012345678';
const tick = () => new Promise(resolve => setImmediate(resolve));
function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}
function database({ releaseResult = 1, releaseError = false, acquisitionResult = 1, acquisitionError = false } = {}) {
  const connections = [];
  const pool = {
    async getConnection() {
      const connection = {
        queries: [], released: 0, destroyed: 0,
        async execute(sql, params) {
          this.queries.push({ sql, params });
          if (sql.includes('GET_LOCK')) {
            if (acquisitionError) throw new Error('acquisition transport failed');
            return [[{ acquired: acquisitionResult }]];
          }
          if (sql.includes('RELEASE_LOCK')) {
            if (releaseError) throw new Error('release failed');
            return [[{ released: releaseResult }]];
          }
          throw new Error('Unexpected SQL');
        },
        release() { this.released++; },
        destroy() { this.destroyed++; },
      };
      connections.push(connection);
      return connection;
    },
  };
  return { getPool: () => pool, connections };
}

test('urgent audit work jumps a same-guild join backlog without preempting active work', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool });
  const gate = deferred();
  const order = [];
  const first = lock(GUILD, async () => { order.push('active'); await gate.promise; order.push('active-finished'); });
  await tick();
  const join1 = lock(GUILD, () => order.push('join-1'));
  const join2 = lock(GUILD, () => order.push('join-2'));
  const command = lock(GUILD, () => order.push('command'), { priority: 50 });
  const audit1 = lock(GUILD, () => order.push('audit-1'), { priority: 100 });
  const audit2 = lock(GUILD, () => order.push('audit-2'), { priority: 100 });
  await tick();
  assert.deepEqual(order, ['active']);
  gate.resolve();
  await Promise.all([first, join1, join2, command, audit1, audit2]);
  assert.deepEqual(order, ['active', 'active-finished', 'audit-1', 'audit-2', 'command', 'join-1', 'join-2']);
  assert.equal(db.connections.every(connection => connection.released === 1 && connection.destroyed === 0), true);
});

test('callbacks for the same guild remain serial through named-lock release', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool });
  const gate = deferred();
  let active = 0;
  let maximum = 0;
  const work = () => lock(GUILD, async () => {
    active++;
    maximum = Math.max(maximum, active);
    await gate.promise;
    active--;
  });
  const tasks = [work(), work(), work()];
  await tick();
  assert.equal(active, 1);
  assert.equal(db.connections.length, 1);
  gate.resolve();
  await Promise.all(tasks);
  assert.equal(maximum, 1);
  for (const connection of db.connections) {
    assert.equal(connection.queries.length, 2);
    assert.deepEqual(connection.queries[0].params, [`sentinel:${GUILD}`]);
    assert.deepEqual(connection.queries[1].params, [`sentinel:${GUILD}`]);
  }
});

test('cross-guild execution defaults to at most four active callbacks', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool });
  const gate = deferred();
  let active = 0;
  let maximum = 0;
  let started = 0;
  const tasks = Array.from({ length: 9 }, (_, i) => lock(String(BigInt(GUILD) + BigInt(i)), async () => {
    active++;
    started++;
    maximum = Math.max(maximum, active);
    await gate.promise;
    active--;
  }));
  await tick();
  assert.equal(started, 4);
  assert.equal(db.connections.length, 4);
  gate.resolve();
  await Promise.all(tasks);
  assert.equal(maximum, 4);
  assert.equal(started, 9);
});

test('global scheduling prefers urgent eligible guilds after a slot is released', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool, maxActive: 1 });
  const gate = deferred();
  const order = [];
  const active = lock(GUILD, () => gate.promise);
  await tick();
  const normal = lock('223456789012345678', () => order.push('normal'));
  const urgent = lock('323456789012345678', () => order.push('urgent'), { priority: 100 });
  gate.resolve();
  await Promise.all([active, normal, urgent]);
  assert.deepEqual(order, ['urgent', 'normal']);
});

test('rejected callbacks release locks and advance same-guild and cross-guild waiters', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool, maxActive: 1 });
  const gate = deferred();
  const first = lock(GUILD, async () => { await gate.promise; throw new Error('intentional callback failure'); });
  const rejection = assert.rejects(first, /intentional callback failure/);
  const next = lock(GUILD, () => 'same-guild');
  const other = lock('223456789012345678', () => 'other-guild');
  gate.resolve();
  assert.deepEqual(await Promise.all([next, other]), ['same-guild', 'other-guild']);
  await rejection;
  assert.equal(db.connections.length, 3);
  assert.equal(db.connections.every(connection => connection.released === 1), true);
});

test('waiting queue cap rejects normal overflow and reserves additional capacity for urgent work', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool, maxActive: 1, maxQueued: 2, reserved: 1 });
  const gate = deferred();
  const order = [];
  const active = lock(GUILD, () => gate.promise);
  const normal1 = lock(GUILD, () => order.push('normal-1'));
  const normal2 = lock(GUILD, () => order.push('normal-2'));
  await assert.rejects(lock(GUILD, () => assert.fail('overflow ran')), /queue full/);
  const urgent = lock(GUILD, () => order.push('urgent'), { priority: 100 });
  await assert.rejects(lock(GUILD, () => assert.fail('reserved overflow ran'), { priority: 100 }), /queue full/);
  await assert.rejects(lock('223456789012345678', () => assert.fail('normal used reserve')), /queue full/);
  gate.resolve();
  await Promise.all([active, normal1, normal2, urgent]);
  assert.deepEqual(order, ['urgent', 'normal-1', 'normal-2']);
  assert.equal(await lock(GUILD, () => 'recovered'), 'recovered');
});

test('a full waiting queue does not block work that can use an idle slot immediately', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool, maxActive: 2, maxQueued: 1, reserved: 0 });
  const gate = deferred();
  const first = lock(GUILD, () => gate.promise);
  const queued = lock(GUILD, () => 'queued');
  const immediate = lock('223456789012345678', () => 'immediate');
  assert.equal(await immediate, 'immediate');
  gate.resolve();
  await Promise.all([first, queued]);
});

test('failed RELEASE_LOCK responses destroy the physical connection instead of pooling it', async () => {
  for (const options of [{ releaseResult: 0 }, { releaseResult: null }, { releaseError: true }]) {
    const db = database(options);
    const lock = createGuildLock({ getPool: db.getPool, maxActive: 1 });
    assert.equal(await lock(GUILD, () => 'completed'), 'completed');
    assert.equal(db.connections[0].destroyed, 1);
    assert.equal(db.connections[0].released, 0);
    assert.equal(await lock(GUILD, () => 'continues'), 'continues');
  }
});

test('failed acquisition rejects without running callbacks and frees scheduler slots', async () => {
  for (const [options, destroyed] of [[{ acquisitionResult: 0 }, 0], [{ acquisitionError: true }, 1]]) {
    const db = database(options);
    const lock = createGuildLock({ getPool: db.getPool, maxActive: 1 });
    const first = lock(GUILD, () => assert.fail('unacquired callback ran'));
    const next = lock(GUILD, () => assert.fail('unacquired waiter ran'));
    await Promise.all([assert.rejects(first, /lock unavailable|transport/), assert.rejects(next, /lock unavailable|transport/)]);
    assert.equal(db.connections.length, 2);
    assert.equal(db.connections[0].destroyed, destroyed);
    assert.equal(db.connections[0].released, destroyed ? 0 : 1);
  }
});

test('IDs, callbacks, priorities, and scheduler bounds are validated before acquiring connections', async () => {
  const db = database();
  const lock = createGuildLock({ getPool: db.getPool });
  for (const id of ['', 'bad', '123', 123456789012345678n, null]) {
    await assert.rejects(lock(id, () => {}), /guild ID/);
  }
  for (const priority of [-1, 101, Infinity, NaN, '100', null]) {
    await assert.rejects(lock(GUILD, () => {}, { priority }), /priority/);
  }
  await assert.rejects(lock(GUILD, null), /callback/);
  await assert.rejects(lock(GUILD, () => {}, null), /options/);
  assert.equal(db.connections.length, 0);
  assert.equal(await lock(GUILD, () => 'fractional', { priority: 0.5 }), 'fractional');
  for (const options of [{ maxActive: 0 }, { maxActive: 1.5 }, { maxQueued: -1 }, { reserved: NaN }, { getPool: null }]) {
    assert.throws(() => createGuildLock(options));
  }
});
