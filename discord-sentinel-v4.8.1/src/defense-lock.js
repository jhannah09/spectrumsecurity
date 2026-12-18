import { getPool as defaultGetPool } from './db.js';

/**
 * Bound work before acquiring connections. Each guild is serial; pending work
 * runs by descending priority, FIFO for ties, without preempting active work.
 * Named locks additionally coordinate accidental concurrent bot processes.
 * maxQueued counts waiting callbacks; active callbacks have a separate limit.
 * Priorities above zero can use reserved waiting capacity during join floods.
 */
export function createGuildLock({ getPool = defaultGetPool, maxActive = 4, maxQueued = 1000, reserved = 32 } = {}) {
  if (typeof getPool !== 'function') throw new TypeError('getPool must be a function');
  if (!Number.isSafeInteger(maxActive) || maxActive < 1) throw new RangeError('maxActive must be a positive integer');
  for (const [key, value] of [['maxQueued', maxQueued], ['reserved', reserved]]) {
    if (!Number.isSafeInteger(value) || value < 0) throw new RangeError(`${key} must be a nonnegative integer`);
  }
  if (!Number.isSafeInteger(maxQueued + reserved)) throw new RangeError('Total queue capacity is too large');

  const guilds = new Map();
  let active = 0;
  let queued = 0;
  let sequence = 0;

  const precedes = (a, b) => a.priority > b.priority || (a.priority === b.priority && a.sequence < b.sequence);

  async function executeLocked(task) {
    let db;
    let acquired = false;
    let healthy = true;
    try {
      db = await getPool().getConnection();
      let row;
      try {
        [[row]] = await db.execute('SELECT GET_LOCK(?, 5) AS acquired', [`sentinel:${task.guildId}`]);
      } catch (error) {
        // A transport failure can leave acquisition uncertain. Do not return
        // that connection to the pool with a possibly held named lock.
        healthy = false;
        throw error;
      }
      if (Number(row?.acquired) !== 1) throw new Error('Security lock unavailable');
      acquired = true;
      return await task.callback(db);
    } finally {
      if (db) {
        if (acquired) {
          try {
            const [[released]] = await db.execute('SELECT RELEASE_LOCK(?) AS released', [`sentinel:${task.guildId}`]);
            healthy = Number(released?.released) === 1;
          } catch { healthy = false; }
        }
        // Failed/uncertain release must close the physical connection because
        // pooled MySQL named locks survive returning a connection to the pool.
        try {
          if (healthy) db.release();
          else db.destroy();
        } catch {
          try { db.destroy(); } catch { /* Scheduler progress must survive cleanup errors. */ }
        }
      }
    }
  }

  async function run(task, state) {
    try { task.resolve(await executeLocked(task)); }
    catch (error) { task.reject(error); }
    finally {
      active--;
      state.running = false;
      if (!state.waiting.length) guilds.delete(task.guildId);
      drain();
    }
  }

  function drain() {
    while (active < maxActive) {
      let selectedState;
      let selectedTask;
      for (const state of guilds.values()) {
        if (state.running || !state.waiting.length) continue;
        const candidate = state.waiting[0];
        if (!selectedTask || precedes(candidate, selectedTask)) {
          selectedTask = candidate;
          selectedState = state;
        }
      }
      if (!selectedTask) return;
      selectedState.waiting.shift();
      queued--;
      selectedState.running = true;
      active++;
      void run(selectedTask, selectedState);
    }
  }

  return async function withGuildLock(guildId, callback, options = {}) {
    if (typeof guildId !== 'string' || !/^\d{16,22}$/.test(guildId)) throw new Error('Invalid guild ID');
    if (typeof callback !== 'function') throw new TypeError('Security callback must be a function');
    if (options === null || typeof options !== 'object' || Array.isArray(options)) throw new TypeError('Lock options must be an object');
    const priority = options.priority === undefined ? 0 : options.priority;
    if (typeof priority !== 'number' || !Number.isFinite(priority) || priority < 0 || priority > 100) {
      throw new RangeError('priority must be a finite number from 0 to 100');
    }
    let state = guilds.get(guildId);
    const immediate = active < maxActive && !state?.running;
    const capacity = maxQueued + (priority > 0 ? reserved : 0);
    if (!immediate && queued >= capacity) throw new Error('Security work queue full; inspect event delivery');
    if (!state) {
      state = { running: false, waiting: [] };
      guilds.set(guildId, state);
    }
    return new Promise((resolve, reject) => {
      const task = { guildId, callback, priority, sequence: sequence++, resolve, reject };
      const index = state.waiting.findIndex(other => precedes(task, other));
      if (index === -1) state.waiting.push(task);
      else state.waiting.splice(index, 0, task);
      queued++;
      drain();
    });
  };
}

export const withGuildLock = createGuildLock();
