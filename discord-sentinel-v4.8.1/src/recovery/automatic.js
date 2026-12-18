import {getPool} from '../db.js';
import {withGuildLock} from '../defense-lock.js';
import {defenseConfig,jsonValue} from '../defense-store.js';
import {log} from '../logger.js';
import {sendSecurityAlert} from '../alerts/dispatcher.js';
import {captureGuildSnapshot} from './capture.js';
import {prepareRecovery} from './service.js';
import {saveSnapshot,getRestorePlan} from './store.js';
import {executeRestorePlan} from './execute.js';

export function eligibleAction(actions,event){
  if(actions.length!==1)return false;
  const [a]=actions;
  if(a.status!=='planned'||a.oldId!==event.targetId||a.dangerous||a.before!=null||a.deps.some(dep=>dep.kind!=='role'||dep.oldId!==event.guildId))return false;
  if(event.kind==='role_delete')return a.kind==='role_create'&&BigInt(a.after.permissions)===0n;
  return event.kind==='channel_delete'&&a.kind==='channel_create'&&
    a.after.permissionOverwrites.every(o=>o.type===0&&BigInt(o.allow)===0n);
}

let keys;
const scheduled=new Map(), running=new Set(),dirty=new Set();
async function setting(db,id){
  const [[row]]=await db.execute('SELECT * FROM spectrum_automation WHERE guild_id=? AND enabled=1',[id]);
  return row;
}
async function capture(guild,changed){
  await withGuildLock(guild.id,async db=>{
    const cfg=await setting(db,guild.id);
    if(!cfg||cfg.baseline&&Date.now()-Number(cfg.captured_ms)<(changed?60000:1800000))return;
    const [[blocked]]=await db.execute(`SELECT 1 FROM defense_guilds d WHERE guild_id=? AND
      (hold=1 OR EXISTS(SELECT 1 FROM defense_incidents WHERE guild_id=d.guild_id AND status='open')
      OR EXISTS(SELECT 1 FROM defense_events WHERE guild_id=d.guild_id AND kind IN ('channel_delete','role_delete') AND occurred_ms>?))`,[guild.id,Date.now()-120000]);
    if(blocked)return;
    const fresh=await guild.fetch();
    if(fresh.ownerId!==cfg.owner_id)return;
    const snapshot=await captureGuildSnapshot(fresh,cfg.owner_id);
    // Never promote a baseline missing an earlier object without an owner reset.
    if(cfg.baseline){
      const {snapshot:old}=await getSnapshot(db,guild.id,cfg.baseline,keys);
      for(const field of ['roles','channels']){
        const ids=new Set(snapshot[field].map(x=>x.id));
        if(old[field].some(x=>!ids.has(x.id)))return;
      }
    }
    const record=await saveSnapshot(db,snapshot,cfg.owner_id,'Scheduled protection snapshot',keys);
    await db.execute('UPDATE spectrum_automation SET baseline=?,captured_ms=? WHERE guild_id=?',[record.id,record.createdAt,guild.id]);
    await db.execute(`INSERT INTO spectrum_baselines(guild_id,snapshot_id) VALUES(?,?)`,[guild.id,record.id]);
    const [history]=await db.execute(`SELECT s.id,s.created_ms FROM recovery_snapshots s JOIN spectrum_baselines b
      ON b.snapshot_id=s.id AND b.guild_id=s.guild_id WHERE s.guild_id=? ORDER BY s.created_ms DESC`,[guild.id]);
    const seen=new Set();
    for(const item of history){
      const age=Date.now()-Number(item.created_ms);
      const bucket=age<172800000?'h'+Math.floor(item.created_ms/3600000):'d'+Math.floor(item.created_ms/86400000);
      if(age<14*86400000&&!seen.has(bucket)){seen.add(bucket);continue;}
      if(item.id!==record.id)await db.execute(`DELETE FROM recovery_snapshots WHERE guild_id=? AND id=?
        AND NOT EXISTS(SELECT 1 FROM recovery_restore_plans WHERE guild_id=? AND (snapshot_id=? OR safety_snapshot_id=?))`,
        [guild.id,item.id,guild.id,item.id,item.id]);
    }
  });
}
import {getSnapshot} from './store.js';
export function scheduleBaseline(guild){
  if(!keys)return;
  clearTimeout(scheduled.get(guild.id));
  scheduled.set(guild.id,setTimeout(()=>{
    scheduled.delete(guild.id);
    capture(guild,true).catch(()=>log('warn','baseline_failed',{guildId:guild.id}));
  },60000).unref());
}
export function startRecovery(client,keyring){
  if(!keyring)return;
  keys=keyring;
  let busy=false;
  async function tick(){
    if(busy)return;
    busy=true;
    try{
      const [rows]=await getPool().execute('SELECT guild_id FROM spectrum_automation WHERE enabled=1 AND (baseline IS NULL OR captured_ms<?)',[Date.now()-1800000]);
      for(const row of rows){
        const guild=client.guilds.cache.get(row.guild_id);
        if(guild)await capture(guild,false).catch(()=>log('warn','baseline_failed',{guildId:guild.id}));
      }
    }catch{log('warn','snapshot_worker_failed',{});}
    finally{busy=false;}
  }
  void tick();
  setInterval(tick,60000).unref();
}

export function recoverAttack(guild,event,burst=false){
  if(!keys||!event.actorId||event.actorId===guild.client.user.id||event.actorId===guild.ownerId)return;
  const key=guild.id+':'+event.actorId;
  if(running.has(key)){dirty.add(key);return;}
  running.add(key);
  void restore(guild,event.actorId,burst).catch(()=>log('error','automatic_restore_failed',{guildId:guild.id})).finally(()=>{
    running.delete(key);
    if(dirty.delete(key))recoverAttack(guild,event);
  });
}
async function restore(guild,actor,burst){
  const id=guild.id;
  for(let i=0;i<10;i++){
    const again=await withGuildLock(id,async db=>{
      const cfg=await setting(db,id);
      if(!cfg?.baseline||Date.now()-cfg.captured_ms>3600000)return false;
      const conf=await defenseConfig(id,db);
      if(!conf?.hold||conf.policy.mode!=='enforce'||conf.policy.trustedActorIds.includes(actor))return false;
      const [[row]]=await db.execute(`SELECT e.payload FROM defense_events e JOIN defense_incidents i
        ON e.guild_id=i.guild_id AND e.actor_id=i.actor_id AND i.status='open' AND i.mode='enforce'
        AND i.rule_id='nuke.actor-burst' AND i.created_ms>=?
        WHERE e.guild_id=? AND e.actor_id=? AND e.kind IN ('channel_delete','role_delete')
        AND e.occurred_ms BETWEEN ? AND ? AND NOT EXISTS(SELECT 1 FROM spectrum_rollbacks r
          WHERE r.guild_id=e.guild_id AND r.event_id=e.event_id)
        ORDER BY e.occurred_ms ASC LIMIT 1`,[Date.now()-120000,id,actor,
          Math.max(Number(cfg.captured_ms),Date.now()-conf.policy.windowSeconds*1000),Date.now()]);
      if(!row)return false;
      const event=jsonValue(row.payload);
      if(event.actorId!==actor||event.guildId!==id||!event.targetId||actor===cfg.owner_id)return false;
      const [claim]=await db.execute("INSERT IGNORE INTO spectrum_rollbacks(guild_id,target_id,event_id,status,created_ms) VALUES(?,?,?,'running',?)",[id,event.targetId,event.id,Date.now()]);
      if(!claim.affectedRows)return false;
      let planId=null,status='review';
      try{
        const plan=await prepareRecovery(db,guild,cfg.baseline,cfg.owner_id,
          {mode:'missing',scope:event.kind==='channel_delete'?'channels':'roles',ids:[event.targetId]},keys);
        planId=plan.id;
        const record=await getRestorePlan(db,id,planId,keys);
        if(eligibleAction(record.plan.actions,event)){
          await db.execute('UPDATE spectrum_rollbacks SET plan_id=? WHERE guild_id=? AND target_id=?',[planId,id,event.targetId]);
          const result=await executeRestorePlan(guild,planId,cfg.owner_id,keys,
            {limit:1,services:{withGuildLock:async(_,fn)=>fn(db)}});
          if(result.status==='completed'&&result.counts.applied===1)status='completed';
        }
      }catch{log('warn','rollback_review',{guildId:id});}
      await db.execute('UPDATE spectrum_rollbacks SET status=?,plan_id=? WHERE guild_id=? AND target_id=?',[status,planId,id,event.targetId]);
      await sendSecurityAlert(guild,'antinuke','Restore '+event.targetId+' · '+status+' · '+(planId||'Manual inspection required'));
      return true;
    },{priority:burst?60:10});
    if(!again)return;
  }
}
