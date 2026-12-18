import mysql from 'mysql2/promise';
import { loadConfig } from './config.js';
let pool;
export function getPool() {
  if (!pool) {
    const c = loadConfig();
    pool = mysql.createPool({host:c.mysqlHost, port:c.mysqlPort, user:c.mysqlUser,
      password:c.mysqlPassword, database:c.mysqlDatabase,
      ssl:c.mysqlSsl ? {rejectUnauthorized:true, minVersion:'TLSv1.2'} : undefined,
      waitForConnections:true, connectionLimit:10, maxIdle:5, idleTimeout:30_000, queueLimit:100,
      connectTimeout:5_000, supportBigNumbers:true, bigNumberStrings:true, charset:'utf8mb4',
      multipleStatements:false, timezone:'Z' });
  }
  return pool;
}
export async function transaction(callback) {
  const conn = await getPool().getConnection();
  try { await conn.beginTransaction(); const result = await callback(conn); await conn.commit(); return result; }
  catch (error) { await conn.rollback(); throw error; }
  finally { conn.release(); }
}
const guildCache = new Map();
export async function guildConfig(guildId) {
  const current = guildCache.get(guildId);
  if (current?.until > Date.now()) return current.value;
  const [rows] = await getPool().execute('SELECT * FROM guild_security WHERE guild_id=?',[guildId]);
  const value = rows[0] || null;
  if (guildCache.size > 4000) guildCache.clear();
  guildCache.set(guildId,{value,until:Date.now()+5000});
  return value;
}
export function invalidateGuild(guildId) { guildCache.delete(guildId); }
export async function auditEvent(guildId, actorId, eventType, details={}) {
  await getPool().execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
    [guildId,actorId,eventType,JSON.stringify(details)]);
}
export async function closePool() { if (pool) {await pool.end(); pool=undefined;} }
