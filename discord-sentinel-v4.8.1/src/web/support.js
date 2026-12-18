import {randomUUID} from 'node:crypto';
import {getPool} from '../db.js';
export async function reference(claim,stage){
  try{
    const db=getPool(),args=[claim.guildId,claim.userId,claim.sessionId];
    await db.execute(`INSERT INTO sentinel_verification_cases
      (id,guild_id,user_id,membership_ms,session_id,stage,expires_at)
      SELECT ?,guild_id,user_id,membership_ms,session_id,?,UTC_TIMESTAMP(3)+INTERVAL 1 DAY
      FROM captcha_sessions WHERE guild_id=? AND user_id=? AND session_id=? AND membership_ms IS NOT NULL
      AND status<>'verified' ON DUPLICATE KEY UPDATE stage=?`,[randomUUID(),stage,...args,stage]);
    const [[row]]=await db.execute(`SELECT id FROM sentinel_verification_cases WHERE guild_id=? AND user_id=?
      AND session_id=? AND expires_at>UTC_TIMESTAMP(3)`,args);
    return row?' Reference: '+row.id:'';
  }catch{return '';}
}
