import { transaction, getPool } from './db.js';
import { hashToken, isToken, randomToken, sessionId } from './core/tokens.js';
import { nextFailedAttempt } from './core/policy.js';

const LOCKOUT_MS = 15 * 60_000;
const VALIDATION_STALE_MS = 30_000;
const ms = (v) => Number(v);

export async function clearMemberSession(guildId,userId) {
  await getPool().execute('DELETE FROM captcha_sessions WHERE guild_id=? AND user_id=?',[guildId,userId]);
}
export async function isQuarantined(guildId,userId,db=getPool()) {
  const [[row]]=await db.execute(`SELECT status FROM quarantined_members
    WHERE guild_id=? AND user_id=? AND status<>'released' LIMIT 1`,[guildId,userId]);
  return Boolean(row);
}

export async function beginWebChallenge(config,guildId,userId,membershipMs=null) {
  return transaction(async(db)=>{
    const now=Date.now(), sid=sessionId(), ticket=randomToken(), ticketHash=hashToken(ticket);
    // INSERT IGNORE creates and locks a new row; UPDATE of an existing row occurs only after FOR UPDATE below.
    const [insert] = await db.execute(`INSERT IGNORE INTO captcha_sessions
      (guild_id,user_id,session_id,ticket_hash,attempts,status,issued_ms,expires_ms,updated_ms,membership_ms)
      VALUES (?,?,?,?,0,'pending',?,?,?,?)`,
      [guildId,userId,sid,ticketHash,now,now+config.captcha_timeout_seconds*1000,now,membershipMs]);
    if (insert.affectedRows) return {kind:'created',ticket};
    const [[row]] = await db.execute('SELECT * FROM captcha_sessions WHERE guild_id=? AND user_id=? FOR UPDATE',[guildId,userId]);
    if (!row) throw new Error('Session unavailable');
    // An offline leave/rejoin must invalidate grants from the previous membership.
    const sameMembership=membershipMs!==null && row.membership_ms!==null && Number(row.membership_ms)===membershipMs;
    if (sameMembership && row.status==='granting') return {kind:'granting'};
    // If a verified role was removed or a member rejoined while the bot was offline,
    // Discord's live role check in startChallenge allows a fresh session.
    if (sameMembership && row.status==='locked' && ms(row.locked_until_ms)>now) return {kind:'locked'};
    if (sameMembership && row.status==='validating' && ms(row.validating_since_ms)+VALIDATION_STALE_MS>now) return {kind:'validating'};
    if (sameMembership && row.status==='pending' && ms(row.expires_ms)>now && now-ms(row.issued_ms)<config.captcha_reissue_cooldown_seconds*1000) {
      return {kind:'cooldown',seconds:Math.ceil((config.captcha_reissue_cooldown_seconds*1000-(now-ms(row.issued_ms)))/1000)};
    }
    const attempts=sameMembership && row.status==='pending' && ms(row.expires_ms)>now ? row.attempts : 0;
    await db.execute(`UPDATE captcha_sessions SET session_id=?,ticket_hash=?,browser_hash=NULL,
      attempts=?,status='pending',issued_ms=?,expires_ms=?,locked_until_ms=NULL,
      validating_since_ms=NULL,validation_nonce=NULL,last_error=NULL,updated_ms=?,membership_ms=? WHERE guild_id=? AND user_id=?`,
      [sid,ticketHash,attempts,now,now+config.captcha_timeout_seconds*1000,now,membershipMs,guildId,userId]);
    return {kind:'created',ticket};
  });
}

export async function findTicket(ticket) {
  if (!isToken(ticket)) return null;
  const [rows]=await getPool().execute(`SELECT s.guild_id,s.user_id,s.session_id FROM captcha_sessions s
    JOIN guild_security g ON g.guild_id=s.guild_id
    WHERE s.ticket_hash=? AND s.status='pending' AND s.expires_ms>? AND g.enabled=1`,[hashToken(ticket),Date.now()]);
  return rows[0] || null;
}

export async function createOAuthState(ticket,nonce) {
  if (!isToken(ticket) || !isToken(nonce)) return null;
  return transaction(async (db)=>{
    const now=Date.now(), ticketHash=hashToken(ticket);
    const [[session]]=await db.execute(`SELECT s.session_id FROM captcha_sessions s
      JOIN guild_security g ON g.guild_id=s.guild_id
      WHERE s.ticket_hash=? AND s.status='pending' AND s.expires_ms>? AND g.enabled=1 FOR UPDATE`,[ticketHash,now]);
    if (!session) return null;
    const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM oauth_states WHERE ticket_hash=? AND expires_ms>?',[ticketHash,now]);
    if (count.total>=5) return null;
    const state=randomToken();
    await db.execute('INSERT INTO oauth_states (state_hash,nonce_hash,ticket_hash,expires_ms) VALUES (?,?,?,?)',
      [hashToken(state),hashToken(nonce),ticketHash,now+5*60_000]);
    return state;
  });
}

export async function consumeOAuthState(state,nonce) {
  if (!isToken(state) || !isToken(nonce)) return null;
  return transaction(async (db)=>{
    const [[row]]=await db.execute('SELECT * FROM oauth_states WHERE state_hash=? FOR UPDATE',[hashToken(state)]);
    if (!row) return null;
    await db.execute('DELETE FROM oauth_states WHERE state_hash=?',[hashToken(state)]);
    if (ms(row.expires_ms)<=Date.now() || row.nonce_hash!==hashToken(nonce)) return null;
    const [[session]]=await db.execute(`SELECT s.guild_id,s.user_id,s.session_id,s.ticket_hash
      FROM captcha_sessions s JOIN guild_security g ON g.guild_id=s.guild_id
      WHERE s.ticket_hash=? AND s.status='pending' AND s.expires_ms>? AND g.enabled=1`,[row.ticket_hash,Date.now()]);
    return session || null;
  });
}

export async function authorizeBrowser(session,userId) {
  if (!session || session.user_id!==userId) return null;
  const secret=randomToken(), now=Date.now();
  const [result]=await getPool().execute(`UPDATE captcha_sessions SET browser_hash=?,ticket_hash=NULL,updated_ms=?
    WHERE guild_id=? AND user_id=? AND session_id=? AND ticket_hash=? AND status='pending' AND expires_ms>?`,
    [hashToken(secret),now,session.guild_id,userId,session.session_id,session.ticket_hash,now]);
  return result.affectedRows===1 ? secret : null;
}

export async function browserSession(secret) {
  if (!isToken(secret)) return null;
  const [rows]=await getPool().execute(`SELECT s.guild_id,s.user_id,s.session_id,s.expires_ms,s.attempts,g.captcha_max_attempts
    FROM captcha_sessions s JOIN guild_security g ON g.guild_id=s.guild_id
    WHERE s.browser_hash=? AND s.status='pending' AND s.expires_ms>? AND g.enabled=1`,[hashToken(secret),Date.now()]);
  return rows[0] || null;
}

export async function claimVerification(browserSecret) {
  if (!isToken(browserSecret)) return {kind:'invalid'};
  return transaction(async (db)=>{
    const [[row]]=await db.execute(`SELECT s.*,g.enabled,g.captcha_max_attempts FROM captcha_sessions s
      JOIN guild_security g ON g.guild_id=s.guild_id WHERE s.browser_hash=? FOR UPDATE`,[hashToken(browserSecret)]);
    const now=Date.now();
    if (!row || !row.enabled) return {kind:'invalid'};
    if (ms(row.expires_ms)<=now) return {kind:'expired'};
    if (row.status==='validating' && ms(row.validating_since_ms)+VALIDATION_STALE_MS>now) return {kind:'busy'};
    if (row.status!=='pending' && row.status!=='validating') return {kind:'invalid'};
    if (row.attempts>=row.captcha_max_attempts) return {kind:'locked'};
    const nonce=sessionId();
    await db.execute(`UPDATE captcha_sessions SET status='validating',validation_nonce=?,validating_since_ms=?,updated_ms=?
      WHERE guild_id=? AND user_id=?`,[nonce,now,now,row.guild_id,row.user_id]);
    return {kind:'claimed',guildId:row.guild_id,userId:row.user_id,sessionId:row.session_id,nonce};
  });
}

export async function finishVerification(claim,passed,maxAttempts) {
  return transaction(async (db)=>{
    const [[row]]=await db.execute(`SELECT * FROM captcha_sessions WHERE guild_id=? AND user_id=? FOR UPDATE`,[claim.guildId,claim.userId]);
    if (!row || row.status!=='validating' || row.validation_nonce!==claim.nonce || row.session_id!==claim.sessionId) return {kind:'stale'};
    const now=Date.now();
    if (ms(row.expires_ms)<=now) {
      await db.execute(`UPDATE captcha_sessions SET status='expired',browser_hash=NULL,ticket_hash=NULL,updated_ms=? WHERE guild_id=? AND user_id=?`,[now,claim.guildId,claim.userId]);
      return {kind:'expired'};
    }
    if (passed) {
      await db.execute(`UPDATE captcha_sessions SET status='granting',browser_hash=NULL,ticket_hash=NULL,
        validation_nonce=NULL,validating_since_ms=NULL,last_error=NULL,updated_ms=? WHERE guild_id=? AND user_id=?`,[now,claim.guildId,claim.userId]);
      return {kind:'accepted'};
    }
    const outcome=nextFailedAttempt(row.attempts,maxAttempts);
    await db.execute(`UPDATE captcha_sessions SET attempts=?,status=?,locked_until_ms=?,
      browser_hash=IF(?='locked',NULL,browser_hash),validation_nonce=NULL,validating_since_ms=NULL,updated_ms=?
      WHERE guild_id=? AND user_id=?`,
      [outcome.attempts,outcome.locked?'locked':'pending',outcome.locked?now+LOCKOUT_MS:null,
        outcome.locked?'locked':'pending',now,claim.guildId,claim.userId]);
    return {kind:outcome.locked?'locked':'incorrect',remaining:Math.max(0,maxAttempts-outcome.attempts)};
  });
}

export async function releaseVerification(claim) {
  const now=Date.now();
  await getPool().execute(`UPDATE captcha_sessions SET status='pending',validation_nonce=NULL,validating_since_ms=NULL,updated_ms=?
    WHERE guild_id=? AND user_id=? AND session_id=? AND status='validating' AND validation_nonce=?`,
    [now,claim.guildId,claim.userId,claim.sessionId,claim.nonce]);
}
export async function markVerified(guildId,userId,sid,db=getPool()) {
  const [result]=await db.execute(`UPDATE captcha_sessions SET status='verified',updated_ms=?,last_error=NULL WHERE guild_id=? AND user_id=? AND session_id=? AND status='granting'`,
    [Date.now(),guildId,userId,sid]);
  if (result.affectedRows!==1) throw new Error('Verification session changed during role grant');
}
export async function markGrantFailure(guildId,userId,sid,reason) {
  await getPool().execute(`UPDATE captcha_sessions SET updated_ms=?,last_error=? WHERE guild_id=? AND user_id=? AND session_id=? AND status='granting'`,
    [Date.now(),String(reason).slice(0,200),guildId,userId,sid]);
}
export async function pendingGrants(limit=25) {
  const [rows]=await getPool().execute(`SELECT s.guild_id,s.user_id,s.session_id FROM captcha_sessions s
    LEFT JOIN defense_guilds d ON d.guild_id=s.guild_id
    LEFT JOIN raid_states r ON r.guild_id=s.guild_id
    WHERE s.status='granting' AND s.membership_ms IS NOT NULL AND s.updated_ms<? AND COALESCE(d.hold,0)=0
      AND NOT (COALESCE(r.status,'ended') IN ('planned','active','degraded') AND COALESCE(r.expires_ms,0)>?)
      AND NOT EXISTS (SELECT 1 FROM recovery_restore_plans p WHERE p.guild_id=s.guild_id AND p.status IN ('running','review'))
      AND NOT EXISTS (SELECT 1 FROM quarantined_members q WHERE q.guild_id=s.guild_id AND q.user_id=s.user_id AND q.status<>'released')
    ORDER BY s.updated_ms ASC LIMIT ?`,[Date.now()-15_000,Date.now(),limit]);
  return rows;
}
export async function cleanupSessions() {
  const now=Date.now(),week=7*24*60*60_000;
  await getPool().execute('DELETE FROM oauth_states WHERE expires_ms<?',[now]);
  await getPool().execute(`DELETE FROM captcha_sessions WHERE
    (status IN ('verified','expired','locked') AND updated_ms<?) OR
    (status='pending' AND expires_ms<?) OR
    (status='validating' AND expires_ms<?)`,[now-week,now-week,now-week]);
}
