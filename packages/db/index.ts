import mysql, { type RowDataPacket } from 'mysql2/promise'

let pool: mysql.Pool | undefined
function database() {
  const uri = process.env.DASHBOARD_DATABASE_URL
  if (!uri) throw new Error('Missing dashboard database URL')
  return pool ??= mysql.createPool(uri)
}

interface Incident extends RowDataPacket {
  id: string
  rule_id: string
  status: string
  mode: string
  score: number
  created_ms: number
}

// Pass only guilds returned by the current user's fresh Discord request.
export type Change = {kind:'policy',score:number,auto:boolean}|{kind:'resolve',incident:string}|{kind:'release'}
export async function saveProtection(ids:string[],id:string,owner:string,version:string,change:Change){
  if(!ids.includes(id)||!/^\d{16,21}$/.test(id)||!/^\d{16,21}$/.test(owner))throw Error('Owner access required')
  if(!/^\d+:\d+$/.test(version))throw Error('Invalid policy')
  const db=await database().getConnection()
  const key='sentinel:'+id
  try {
    const [locks]=await db.execute<RowDataPacket[]>('SELECT GET_LOCK(?,5) ok',[key])
    if(!locks[0].ok)throw Error('Policy busy')
    await db.beginTransaction()
    const [rows]=await db.execute<RowDataPacket[]>(`SELECT d.updated_ms,a.revision FROM defense_guilds d
      LEFT JOIN spectrum_automation a USING(guild_id) WHERE d.guild_id=? FOR UPDATE`,[id])
    if(!rows.length||version!==rows[0].updated_ms+':'+(rows[0].revision??0))throw Error('Reload stale policy')
    if(change.kind==='resolve'){
      if(!/^[a-f0-9-]{36}$/.test(change.incident))throw Error('Invalid incident')
      const [result]=await db.execute<mysql.ResultSetHeader>("UPDATE defense_incidents SET status='resolved',resolved_ms=? WHERE guild_id=? AND id=? AND status='open'",[Date.now(),id,change.incident])
      if(!result.affectedRows)throw Error('Incident no longer open')
    }else if(change.kind==='release'){
      const [result]=await db.execute<mysql.ResultSetHeader>(`UPDATE defense_guilds SET hold=0,updated_ms=GREATEST(updated_ms+1,?)
        WHERE guild_id=? AND hold=1 AND NOT EXISTS(SELECT 1 FROM defense_incidents WHERE guild_id=? AND status='open' AND mode='enforce')
        AND NOT EXISTS(SELECT 1 FROM recovery_restore_plans WHERE guild_id=? AND status IN ('running','review'))`,[Date.now(),id,id,id])
      if(!result.affectedRows)throw Error('Resolve open incidents and pending recovery first')
    }else if(change.kind==='policy'){
    const {score,auto}=change
    if(!Number.isInteger(score)||score<2||score>1000||typeof auto!=='boolean')throw Error('Invalid policy')
    await db.execute("UPDATE defense_guilds SET policy=JSON_SET(policy,'$.nukeScore',CAST(? AS UNSIGNED)), updated_ms=GREATEST(updated_ms+1,?) WHERE guild_id=?",[score,Date.now(),id])
    await db.execute(`INSERT INTO spectrum_automation(guild_id,owner_id,enabled) VALUES(?,?,?)
      ON DUPLICATE KEY UPDATE baseline=IF(owner_id=VALUES(owner_id) AND VALUES(enabled)=1,baseline,NULL),
      owner_id=VALUES(owner_id),enabled=VALUES(enabled),revision=revision+1`,[id,owner,Number(auto)])
    }else throw Error('Unknown operation')
    await db.execute("INSERT INTO security_events(guild_id,actor_id,event_type,details) VALUES(?,?,'dashboard_change',?)",[id,owner,JSON.stringify(change)])
    await db.commit()
  }catch(e){await db.rollback();throw e}
  finally{try{await db.execute('SELECT RELEASE_LOCK(?)',[key]);db.release()}catch{db.destroy()}}
}

export async function overview(owned: string[], selected?: string) {
  const ids = owned.filter(id => /^\d{17,20}$/.test(id))
  if (!ids.length) return { ids: [], incidents: [] }
  const [guilds] = await database().execute<RowDataPacket[]>(
    'SELECT guild_id FROM defense_guilds WHERE guild_id IN (' + ids.map(() => '?').join(',') + ')', ids)
  const allowed = guilds.map(row => String(row.guild_id))
  if (!selected || !allowed.includes(selected)) return { ids: allowed, incidents: [] }
  const [incidents] = await database().execute<Incident[]>(
    "SELECT id, rule_id, mode, JSON_VALUE(evidence,'$.score') score, status, created_ms FROM defense_incidents WHERE guild_id=? ORDER BY created_ms DESC LIMIT 25",
    [selected])
  const [settings]=await database().execute<RowDataPacket[]>(`SELECT d.hold, JSON_VALUE(policy,'$.nukeScore') score,
    JSON_VALUE(policy,'$.mode') mode,d.updated_ms,a.revision,a.enabled,a.baseline FROM defense_guilds d
    LEFT JOIN spectrum_automation a USING(guild_id) WHERE d.guild_id=?`,[selected])
  const [cases]=await database().execute<RowDataPacket[]>(`SELECT c.id,c.stage,c.created_at FROM sentinel_verification_cases c
    JOIN captcha_sessions s ON s.guild_id=c.guild_id AND s.user_id=c.user_id AND s.session_id=c.session_id AND s.membership_ms=c.membership_ms
    WHERE c.guild_id=? AND c.status='open' AND s.status<>'verified' AND c.expires_at>UTC_TIMESTAMP(3)
    ORDER BY c.created_at DESC LIMIT 50`,[selected])
  return {ids:allowed, incidents, settings:settings[0], cases}
}
