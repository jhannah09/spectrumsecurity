import {createHash,randomUUID} from 'node:crypto';
import {sealRecovery,openRecovery} from './crypto.js';
import {canonicalJson,validateSnapshot,snapshotSummary} from './schema.js';
import {redactSecrets} from '../core/secrets.js';
import {ensureDefense} from '../defense-store.js';

const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const snowflake=/^\d{16,22}$/;
const json=value=>Buffer.isBuffer(value)?JSON.parse(value.toString('utf8')):typeof value==='string'?JSON.parse(value):value;
const context=(purpose,guildId,id)=>({purpose,guildId,id});
const PLAN_STATUSES=new Set(['draft','running','completed','review','cancelled','expired']);
const ACTION_STATUSES=new Set(['planned','running','applied','skipped','blocked','conflict','review']);
const fingerprint=value=>createHash('sha256').update(canonicalJson(value)).digest('hex');
const same=(left,right)=>canonicalJson(left)===canonicalJson(right);
const mapKey=(kind,id)=>`${kind}:${id}`;
function stateFailure() {throw new Error('Restore plan state could not be authenticated');}
function timestamp(value) {const result=Number(value);if(!Number.isSafeInteger(result)||result<1)stateFailure();return result;}
function resultFingerprint(action,mappings) {
  const after=structuredClone(action.after),resolve=(kind,oldId)=>{
    if(!oldId)return null;
    const mapping=mappings.get(mapKey(kind,oldId));
    if(!mapping?.newId)stateFailure();
    return mapping.newId;
  };
  if(action.objectType==='channel') {
    after.parentId=resolve('channel',after.parentId);
    after.permissionOverwrites=after.permissionOverwrites.map(overwrite=>({...overwrite,
      id:overwrite.type===0?resolve('role',overwrite.id):overwrite.id}))
      .sort((left,right)=>left.type-right.type||left.id.localeCompare(right.id));
  } else if(action.objectType==='guild') {
    after.afkChannelId=resolve('channel',after.afkChannelId);after.systemChannelId=resolve('channel',after.systemChannelId);
  }
  return fingerprint(after);
}
function stateFingerprint(actions,mappings) {
  return fingerprint({actions:actions.map(action=>({id:action.id,status:action.status,targetId:action.targetId,
    receipt:action.details?.authenticatedReceipt?.sha256 || null})),
    mappings:mappings.map(mapping=>({kind:mapping.kind,oldId:mapping.oldId,newId:mapping.newId,status:mapping.status}))});
}
function expectedAppliedMapping(action,targetId) {
  return action.objectType==='guild'?null:{kind:action.objectType,oldId:action.oldId,newId:targetId};
}
export function validRecoveryId(id) {return typeof id==='string'&&uuid.test(id);}
function ids(guildId,id) {
  if(!snowflake.test(guildId)||!validRecoveryId(id)) throw new Error('Invalid recovery identifier');
}
function safeError(error) {return error ? String(redactSecrets(String(error))).slice(0,300):null;}
async function event(db,guildId,actorId,type,details) {
  await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
    [guildId,actorId,type,JSON.stringify(details)]);
}

/** Caller holds the shared guild lock. No plaintext snapshot is stored. */
export async function saveSnapshot(db,snapshot,actorId,label,keyring) {
  const value=validateSnapshot(snapshot),id=randomUUID(),createdAt=value.createdAt;
  if(value.capturedBy!==actorId||!snowflake.test(actorId)) throw new Error('Snapshot capture authority mismatch');
  const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM recovery_snapshots WHERE guild_id=?',[value.guildId]);
  if(Number(count.total)>=100) throw new Error('Snapshot quota reached (100); export and remove unreferenced snapshots first');
  const envelope=sealRecovery(value,context('snapshot',value.guildId,id),keyring);
  const summary=snapshotSummary(value),cleanLabel=String(redactSecrets(String(label||'Manual snapshot'))).replace(/[\r\n\x00-\x1f]/g,' ').slice(0,100);
  await db.beginTransaction();
  try {
    await db.execute(`INSERT INTO recovery_snapshots (id,guild_id,actor_id,label,created_ms,key_id,payload,summary)
      VALUES (?,?,?,?,?,?,?,?)`,[id,value.guildId,actorId,cleanLabel,createdAt,envelope.keyId,Buffer.from(JSON.stringify(envelope)),JSON.stringify(summary)]);
    await event(db,value.guildId,actorId,'recovery_snapshot_created',{snapshotId:id,label:cleanLabel,summary});
    await db.commit();
  } catch(error) {await db.rollback();throw error;}
  return {id,guildId:value.guildId,actorId,label:cleanLabel,createdAt,keyId:envelope.keyId,summary};
}
export async function getSnapshot(db,guildId,id,keyring) {
  ids(guildId,id);
  const [[row]]=await db.execute('SELECT * FROM recovery_snapshots WHERE guild_id=? AND id=?',[guildId,id]);
  if(!row) throw new Error('Snapshot not found in this server');
  const envelope=json(row.payload);
  const snapshot=validateSnapshot(openRecovery(envelope,context('snapshot',guildId,id),keyring));
  if(snapshot.guildId!==guildId||row.id!==id||row.guild_id!==guildId||row.actor_id!==snapshot.capturedBy||
      row.key_id!==envelope.keyId||Number(row.created_ms)!==snapshot.createdAt) throw new Error('Snapshot authenticated metadata does not match');
  return {id:row.id,guildId,actorId:snapshot.capturedBy,label:String(redactSecrets(String(row.label))).slice(0,100),
    createdAt:snapshot.createdAt,keyId:envelope.keyId,summary:snapshotSummary(snapshot),snapshot,envelope};
}
export async function listSnapshots(db,guildId) {
  const [rows]=await db.execute(`SELECT id,label,actor_id,created_ms,key_id,summary FROM recovery_snapshots
    WHERE guild_id=? ORDER BY created_ms DESC LIMIT 100`,[guildId]);
  return rows.map(row=>({id:row.id,label:row.label,actorId:row.actor_id,createdAt:Number(row.created_ms),keyId:row.key_id,summary:json(row.summary)}));
}
export async function exportSnapshot(db,guildId,id,keyring) {
  const row=await getSnapshot(db,guildId,id,keyring);
  return Buffer.from(JSON.stringify({format:'sentinel-encrypted-snapshot',version:1,id:row.id,guildId,envelope:row.envelope},null,2));
}
export async function importSnapshot(db,guildId,actorId,bytes,keyring) {
  if(!Buffer.isBuffer(bytes)||bytes.length>12*1024*1024) throw new Error('Snapshot import exceeds the size limit');
  let bundle;try {bundle=JSON.parse(bytes.toString('utf8'));}catch {throw new Error('Invalid snapshot export');}
  if(bundle?.format!=='sentinel-encrypted-snapshot'||bundle.version!==1||bundle.guildId!==guildId||!validRecoveryId(bundle.id))
    throw new Error('Snapshot format or guild binding does not match this server');
  const snapshot=validateSnapshot(openRecovery(bundle.envelope,context('snapshot',guildId,bundle.id),keyring));
  if(snapshot.guildId!==guildId) throw new Error('Snapshot guild binding is invalid');
  // Import makes a new immutable local copy, reencrypted with the active key.
  return saveSnapshot(db,{...snapshot,capturedBy:actorId},actorId,'Imported encrypted snapshot',keyring);
}
export async function deleteSnapshot(db,guildId,id,actorId) {
  ids(guildId,id);
  const [[used]]=await db.execute(`SELECT COUNT(*) AS total FROM recovery_restore_plans
    WHERE guild_id=? AND (snapshot_id=? OR safety_snapshot_id=?)`,[guildId,id,id]);
  if(Number(used.total)) throw new Error('Snapshot is referenced by a restore plan and must be retained');
  const [result]=await db.execute('DELETE FROM recovery_snapshots WHERE guild_id=? AND id=?',[guildId,id]);
  if(result.affectedRows) await event(db,guildId,actorId,'recovery_snapshot_deleted',{snapshotId:id});
  return result.affectedRows===1;
}
export async function createRestorePlan(db,guildId,snapshotId,actorId,plan,keyring,{safetySnapshotId=null}={}) {
  ids(guildId,snapshotId);
  if(!snowflake.test(actorId)||(safetySnapshotId!==null&&!validRecoveryId(safetySnapshotId))) throw new Error('Invalid restore plan authority');
  if(plan?.version!==1||plan.guildId!==guildId||!Array.isArray(plan.actions)||plan.actions.length>2001||
      !Array.isArray(plan.mappings)||plan.mappings.length>2000||!Number.isSafeInteger(plan.createdAt)||plan.createdAt<1||
      !Number.isSafeInteger(plan.expiresAt)||plan.expiresAt<=plan.createdAt||plan.expiresAt>plan.createdAt+3_600_000)
    throw new Error('Invalid or excessive restore plan');
  const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM recovery_restore_plans WHERE guild_id=?',[guildId]);
  if(Number(count.total)>=200) throw new Error('Restore plan quota reached (200); archive with an operator retention procedure');
  const id=randomUUID(),now=plan.createdAt;
  const authenticatedPlan={...plan,authVersion:1,snapshotId,safetySnapshotId,actorId};
  const envelope=sealRecovery(authenticatedPlan,context('plan',guildId,id),keyring);
  await db.beginTransaction();
  try {
    await db.execute(`INSERT INTO recovery_restore_plans
      (id,guild_id,snapshot_id,safety_snapshot_id,actor_id,status,created_ms,expires_ms,updated_ms,payload)
      VALUES (?,?,?,?,?,'draft',?,?,?,?)`,[id,guildId,snapshotId,safetySnapshotId,actorId,now,plan.expiresAt,now,Buffer.from(JSON.stringify(envelope))]);
    for(let ordinal=0;ordinal<plan.actions.length;ordinal++) {
      const action=plan.actions[ordinal];
      if(!validRecoveryId(action.id)||!['planned','skipped','blocked'].includes(action.status)) throw new Error('Invalid planned action');
      await db.execute(`INSERT INTO recovery_restore_actions
        (id,guild_id,plan_id,ordinal,kind,old_id,target_id,status,last_error,details,updated_ms) VALUES (?,?,?,?,?,?,?,?,?,'{}',?)`,
        [action.id,guildId,id,ordinal,action.kind,action.oldId,action.before?action.oldId:null,action.status,safeError(action.reason),now]);
    }
    for(const mapping of plan.mappings) await db.execute(`INSERT INTO recovery_restore_mappings
      (guild_id,plan_id,object_kind,old_id,new_id,status,updated_ms) VALUES (?,?,?,?,?,?,?)`,
      [guildId,id,mapping.kind,mapping.oldId,mapping.newId||null,mapping.status,now]);
    await event(db,guildId,actorId,'recovery_plan_created',{planId:id,snapshotId,safetySnapshotId,actions:plan.actions.length,options:plan.options});
    await db.commit();
  } catch(error) {await db.rollback();throw error;}
  return {id,guildId,snapshotId,safetySnapshotId,actorId,status:'draft',createdAt:now,expiresAt:plan.expiresAt};
}
export async function getRestorePlan(db,guildId,id,keyring) {
  ids(guildId,id);
  const [[row]]=await db.execute('SELECT * FROM recovery_restore_plans WHERE guild_id=? AND id=?',[guildId,id]);
  if(!row) throw new Error('Restore plan not found in this server');
  const plan=openRecovery(json(row.payload),context('plan',guildId,id),keyring);
  if(plan?.version!==1||plan.authVersion!==1||plan.guildId!==guildId||row.id!==id||row.guild_id!==guildId||
      plan.snapshotId!==row.snapshot_id||plan.safetySnapshotId!==row.safety_snapshot_id||plan.actorId!==row.actor_id||
      Number(row.created_ms)!==plan.createdAt||Number(row.expires_ms)!==plan.expiresAt||!PLAN_STATUSES.has(row.status)||
      !Array.isArray(plan.actions)||plan.actions.length>2001||!Array.isArray(plan.mappings)||plan.mappings.length>2000)
    stateFailure();
  const [actions]=await db.execute('SELECT * FROM recovery_restore_actions WHERE guild_id=? AND plan_id=? ORDER BY ordinal',[guildId,id]);
  const [mappings]=await db.execute('SELECT * FROM recovery_restore_mappings WHERE guild_id=? AND plan_id=? ORDER BY object_kind,old_id',[guildId,id]);
  if(actions.length!==plan.actions.length||mappings.length!==plan.mappings.length)stateFailure();
  const initialMappings=new Map(),currentMappings=new Map(),receipts=new Map();
  for(const mapping of plan.mappings) {
    const key=mapKey(mapping.kind,mapping.oldId);
    if(!['role','channel'].includes(mapping.kind)||initialMappings.has(key)||
        !['existing','unresolved'].includes(mapping.status)||
        (mapping.status==='existing'&&(mapping.newId!==mapping.oldId||!snowflake.test(mapping.newId)))||
        (mapping.status==='unresolved'&&mapping.newId!==null))stateFailure();
    initialMappings.set(key,mapping);
  }
  const seenActions=new Set();
  for(let ordinal=0;ordinal<actions.length;ordinal++) {
    const action=actions[ordinal],approved=plan.actions[ordinal];
    if(!approved||seenActions.has(action.id)||action.id!==approved.id||Number(action.ordinal)!==ordinal||
        action.guild_id!==guildId||action.plan_id!==id||action.kind!==approved.kind||action.old_id!==approved.oldId||
        !ACTION_STATUSES.has(action.status)||!['planned','skipped','blocked'].includes(approved.status))stateFailure();
    seenActions.add(action.id);
    const expectedTarget=approved.before?approved.oldId:null;
    const updatedAt=timestamp(action.updated_ms);
    if(approved.status!=='planned'&&(action.status!==approved.status||action.target_id!==expectedTarget||updatedAt!==plan.createdAt))stateFailure();
    if(action.status==='planned'&&(action.target_id!==expectedTarget||updatedAt!==plan.createdAt))stateFailure();
    if(!approved.kind.endsWith('_create')&&action.target_id!==expectedTarget)stateFailure();
    if(action.target_id!==null&&!snowflake.test(action.target_id))stateFailure();
    const details=json(action.details);
    if(!details||typeof details!=='object'||Array.isArray(details))stateFailure();
    if(action.status==='applied') {
      if(approved.status!=='planned'||!details.authenticatedReceipt)stateFailure();
      let receipt;try {receipt=openRecovery(details.authenticatedReceipt,context('plan',guildId,action.id),keyring);} catch {stateFailure();}
      if(receipt?.type!=='applied-receipt'||receipt.version!==1||receipt.guildId!==guildId||receipt.planId!==id||
          receipt.actionId!==action.id||receipt.kind!==approved.kind||receipt.oldId!==approved.oldId||
          receipt.targetId!==action.target_id||receipt.appliedAt!==updatedAt||
          !/^[0-9a-f]{64}$/.test(receipt.confirmedFingerprint||'')||
          !same(receipt.mapping,expectedAppliedMapping(approved,receipt.targetId)))stateFailure();
      const plainDetails={...details};delete plainDetails.authenticatedReceipt;
      if(!same(plainDetails,receipt.details)||plainDetails.confirmedFingerprint!==receipt.confirmedFingerprint)stateFailure();
      if(approved.objectType==='guild'&&receipt.targetId!==guildId)stateFailure();
      if(approved.kind.endsWith('_update')&&receipt.targetId!==approved.oldId)stateFailure();
      receipts.set(action.id,receipt);
    } else if(Object.hasOwn(details,'authenticatedReceipt'))stateFailure();
  }
  for(const mapping of mappings) {
    const key=mapKey(mapping.object_kind,mapping.old_id),original=initialMappings.get(key);
    if(!original||currentMappings.has(key)||mapping.guild_id!==guildId||mapping.plan_id!==id||
        !['existing','unresolved','created'].includes(mapping.status))stateFailure();
    if(original.status==='existing'&&mapping.new_id!==original.newId)stateFailure();
    const applied=plan.actions.filter(action=>action.objectType===mapping.object_kind&&action.oldId===mapping.old_id&&receipts.has(action.id));
    if(mapping.status==='created') {
      const proof=applied.find(action=>{
        const receipt=receipts.get(action.id);
        return receipt.targetId===mapping.new_id&&receipt.appliedAt===Number(mapping.updated_ms)&&
          (original.status==='existing'?action.kind.endsWith('_update'):action.kind.endsWith('_create'));
      });
      if(!proof||!snowflake.test(mapping.new_id))stateFailure();
    } else if(mapping.status!==original.status||mapping.new_id!==original.newId||applied.length||Number(mapping.updated_ms)!==plan.createdAt)stateFailure();
    currentMappings.set(key,{kind:mapping.object_kind,oldId:mapping.old_id,newId:mapping.new_id,status:mapping.status});
  }
  for(const action of plan.actions) if(receipts.has(action.id)&&
      receipts.get(action.id).confirmedFingerprint!==resultFingerprint(action,currentMappings))stateFailure();
  const normalizedActions=actions.map(a=>({id:a.id,ordinal:Number(a.ordinal),kind:a.kind,oldId:a.old_id,targetId:a.target_id,
    status:a.status,error:a.last_error,details:json(a.details),updatedAt:Number(a.updated_ms)}));
  const normalizedMappings=[...currentMappings.values()];
  if(row.status==='completed'&&normalizedActions.some(action=>['planned','running','review'].includes(action.status)))stateFailure();
  let referenceReport=null;
  if(row.reference_report) {
    let report;try {report=openRecovery(json(row.reference_report),context('plan',guildId,id),keyring);} catch {stateFailure();}
    if(report?.type!=='reference-report'||report.guildId!==guildId||report.planId!==id||
        report.stateFingerprint!==stateFingerprint(normalizedActions,normalizedMappings)||!Array.isArray(report.results))stateFailure();
    referenceReport=report.results;
  }
  return {id,guildId,snapshotId:row.snapshot_id,safetySnapshotId:row.safety_snapshot_id,actorId:row.actor_id,status:row.status,
    createdAt:Number(row.created_ms),expiresAt:Number(row.expires_ms),plan,
    referenceReport,actions:normalizedActions,mappings:normalizedMappings};
}
export async function setPlanStatus(db,guildId,id,status) {
  if(!PLAN_STATUSES.has(status)) throw new Error('Invalid restore plan status');
  const [result]=await db.execute('UPDATE recovery_restore_plans SET status=?,updated_ms=? WHERE guild_id=? AND id=?',[status,Date.now(),guildId,id]);
  if(result.affectedRows!==1) throw new Error('Restore plan is unavailable');
}
export async function startPlan(db,guildId,id,actorId) {
  await ensureDefense(guildId,db);
  await db.beginTransaction();
  try {
    await setPlanStatus(db,guildId,id,'running');
    await db.execute('UPDATE defense_guilds SET hold=1,updated_ms=? WHERE guild_id=?',[Date.now(),guildId]);
    await event(db,guildId,actorId,'recovery_execution_started',{planId:id});
    await db.commit();
  } catch(error) {await db.rollback();throw error;}
}
export async function setActionStatus(db,guildId,planId,actionId,status,{targetId=null,error=null,details={}}={}) {
  if(!ACTION_STATUSES.has(status)||status==='applied'||Object.hasOwn(details,'authenticatedReceipt')) throw new Error('Applied outcomes require an authenticated commit');
  const [result]=await db.execute(`UPDATE recovery_restore_actions SET status=?,target_id=COALESCE(?,target_id),
    last_error=?,details=?,updated_ms=? WHERE guild_id=? AND plan_id=? AND id=? AND status<>'applied'`,
    [status,targetId,safeError(error),JSON.stringify(redactSecrets(details)),Date.now(),guildId,planId,actionId]);
  if(result.affectedRows!==1) {
    // A commit acknowledgement may be lost after its authenticated outcome was
    // persisted. A follow-up error must never erase that committed receipt.
    const [[existing]]=await db.execute('SELECT status FROM recovery_restore_actions WHERE guild_id=? AND plan_id=? AND id=?',[guildId,planId,actionId]);
    if(existing?.status!=='applied')throw new Error('Restore action is unavailable');
  }
}
export async function commitApplied(db,guildId,planId,actionId,{targetId,mapping=null,details={}},keyring) {
  const record=await getRestorePlan(db,guildId,planId,keyring);
  const row=record.actions.find(action=>action.id===actionId),approved=record.plan.actions.find(action=>action.id===actionId);
  if(!row||!approved||approved.status!=='planned'||!['running','review','applied'].includes(row.status)||!snowflake.test(targetId))
    throw new Error('Restore action is not an authorized pending result');
  if(!same(mapping,expectedAppliedMapping(approved,targetId)))throw new Error('Restore mapping does not match the approved action');
  const mapIndex=new Map(record.mappings.map(item=>[mapKey(item.kind,item.oldId),item]));
  const expectedFingerprint=resultFingerprint(approved,mapIndex),cleanDetails=redactSecrets(details);
  if(!cleanDetails||typeof cleanDetails!=='object'||Array.isArray(cleanDetails)||Object.hasOwn(cleanDetails,'authenticatedReceipt')||
      cleanDetails.confirmedFingerprint!==expectedFingerprint)throw new Error('Restore result fingerprint does not match the approved action');
  if(approved.kind.endsWith('_update')&&targetId!==approved.oldId||approved.objectType==='guild'&&targetId!==guildId)
    throw new Error('Restore result target does not match the approved action');
  if(row.status==='applied') {
    if(row.targetId!==targetId||!same(row.details.authenticatedReceipt&&openRecovery(row.details.authenticatedReceipt,context('plan',guildId,actionId),keyring).mapping,mapping))
      throw new Error('Restore action already has a different authenticated result');
    return;
  }
  const appliedAt=Date.now();
  const receipt=sealRecovery({type:'applied-receipt',version:1,guildId,planId,actionId,kind:approved.kind,oldId:approved.oldId,
    targetId,mapping,confirmedFingerprint:expectedFingerprint,details:cleanDetails,appliedAt},context('plan',guildId,actionId),keyring);
  const authenticatedDetails={...cleanDetails,authenticatedReceipt:receipt};
  await db.beginTransaction();
  try {
    const [actionResult]=await db.execute(`UPDATE recovery_restore_actions SET status='applied',target_id=?,last_error=NULL,details=?,updated_ms=?
      WHERE guild_id=? AND plan_id=? AND id=?`,[targetId,JSON.stringify(authenticatedDetails),appliedAt,guildId,planId,actionId]);
    if(actionResult.affectedRows!==1)throw new Error('Restore action is unavailable');
    if(mapping) {
      const [result]=await db.execute(`UPDATE recovery_restore_mappings SET new_id=?,status='created',updated_ms=?
        WHERE guild_id=? AND plan_id=? AND object_kind=? AND old_id=?`,[mapping.newId,appliedAt,guildId,planId,mapping.kind,mapping.oldId]);
      if(result.affectedRows!==1) throw new Error('Restore mapping is unavailable');
    }
    await event(db,guildId,null,'recovery_action_applied',{planId,actionId,targetId,mapping});
    await db.commit();
  } catch(error) {await db.rollback();throw error;}
}
export async function cancelPlan(db,guildId,id,actorId) {
  ids(guildId,id);
  const [[row]]=await db.execute('SELECT status FROM recovery_restore_plans WHERE guild_id=? AND id=?',[guildId,id]);
  if(!row) throw new Error('Restore plan not found in this server');
  if(['completed','cancelled'].includes(row.status)) return false;
  await setPlanStatus(db,guildId,id,'cancelled');
  await event(db,guildId,actorId,'recovery_plan_cancelled',{planId:id});
  return true;
}
export async function setReferenceReport(db,guildId,id,results,keyring) {
  if(!Array.isArray(results)||results.length>5000)throw new Error('Invalid reference repair report');
  const record=await getRestorePlan(db,guildId,id,keyring);
  if(record.status!=='completed')throw new Error('Reference repair requires a completed restore plan');
  const envelope=sealRecovery({type:'reference-report',guildId,planId:id,results:redactSecrets(results),
    stateFingerprint:stateFingerprint(record.actions,record.mappings)},context('plan',guildId,id),keyring);
  await db.execute('UPDATE recovery_restore_plans SET reference_report=?,updated_ms=? WHERE guild_id=? AND id=?',
    [JSON.stringify(envelope),Date.now(),guildId,id]);
}
export async function recoveryTimeline(db,guildId,{hours=24,limit=100}={}) {
  if(!Number.isInteger(hours)||hours<1||hours>720||!Number.isInteger(limit)||limit<1||limit>200) throw new Error('Invalid timeline range');
  const since=Date.now()-hours*3600_000;
  const [rows]=await db.execute(`SELECT * FROM (
    SELECT CONVERT(id USING utf8mb4) COLLATE utf8mb4_unicode_ci AS id,
      _utf8mb4'security' COLLATE utf8mb4_unicode_ci AS source,
      CONVERT(event_type USING utf8mb4) COLLATE utf8mb4_unicode_ci AS event,
      CONVERT(actor_id USING utf8mb4) COLLATE utf8mb4_unicode_ci AS actorId,
      UNIX_TIMESTAMP(created_at)*1000 AS atMs,CONVERT(details USING utf8mb4) COLLATE utf8mb4_unicode_ci AS details
      FROM security_events WHERE guild_id=? AND created_at>=FROM_UNIXTIME(?/1000)
    UNION ALL SELECT CONVERT(id USING utf8mb4) COLLATE utf8mb4_unicode_ci,_utf8mb4'defense' COLLATE utf8mb4_unicode_ci,
      CONVERT(rule_id USING utf8mb4) COLLATE utf8mb4_unicode_ci,CONVERT(actor_id USING utf8mb4) COLLATE utf8mb4_unicode_ci,
      created_ms,CONVERT(JSON_OBJECT('status',status,'mode',mode) USING utf8mb4) COLLATE utf8mb4_unicode_ci
      FROM defense_incidents WHERE guild_id=? AND created_ms>=?
    UNION ALL SELECT CONVERT(id USING utf8mb4) COLLATE utf8mb4_unicode_ci,_utf8mb4'restore' COLLATE utf8mb4_unicode_ci,
      CONVERT(CONCAT('plan_',status) USING utf8mb4) COLLATE utf8mb4_unicode_ci,CONVERT(actor_id USING utf8mb4) COLLATE utf8mb4_unicode_ci,
      updated_ms,CONVERT(JSON_OBJECT('snapshotId',snapshot_id) USING utf8mb4) COLLATE utf8mb4_unicode_ci
      FROM recovery_restore_plans WHERE guild_id=? AND updated_ms>=?
    UNION ALL SELECT CONVERT(id USING utf8mb4) COLLATE utf8mb4_unicode_ci,_utf8mb4'restore_action' COLLATE utf8mb4_unicode_ci,
      CONVERT(CONCAT(kind,'_',status) USING utf8mb4) COLLATE utf8mb4_unicode_ci,NULL,updated_ms,
      CONVERT(JSON_OBJECT('planId',plan_id,'targetId',target_id,'error',last_error) USING utf8mb4) COLLATE utf8mb4_unicode_ci
      FROM recovery_restore_actions WHERE guild_id=? AND updated_ms>=?
    ) timeline ORDER BY atMs DESC,source,id DESC LIMIT ?`,[guildId,since,guildId,since,guildId,since,guildId,since,limit]);
  return rows.map(row=>({...row,atMs:Number(row.atMs),details:redactSecrets(json(row.details))}));
}
