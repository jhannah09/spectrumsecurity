import { AuditLogEvent, PermissionFlagsBits as Permission } from 'discord.js';
import { withGuildLock } from '../defense-lock.js';
import { DANGEROUS_PERMISSIONS } from '../discord/defense-adapter.js';
import { redactSecrets } from '../core/secrets.js';
import { captureGuildSnapshot } from './capture.js';
import { channelState, fingerprint, guildState, roleState } from './plan.js';
import * as store from './store.js';
import {readMembershipSettings,assertMembershipRestoreSafety} from './gate-safety.js';

const ACTIONS = new Set(['role_create','role_update','channel_create','channel_update','guild_update']);
const TERMINAL = new Set(['applied','skipped','blocked','conflict','failed']);
const AUDIT_ACTION = {
  role_create:AuditLogEvent.RoleCreate,role_update:AuditLogEvent.RoleUpdate,
  channel_create:AuditLogEvent.ChannelCreate,channel_update:AuditLogEvent.ChannelUpdate,
  guild_update:AuditLogEvent.GuildUpdate
};
const safeError = error => String(redactSecrets(String(error?.message || error))).slice(0,200);
const same = (a,b) => fingerprint(a)===fingerprint(b);
const key = (kind,id) => `${kind}:${id}`;
const permissionBits = value => BigInt(value?.bitfield ?? value ?? '0');
const reasonFor = (planId,actionId) => `Spectrum Security recovery ${planId} ${actionId}`;

class PreflightError extends Error {
  constructor(message,status='blocked',details={}) { super(message);this.status=status;this.details=details; }
}

function api(services) {
  return {
    lock:services.withGuildLock || withGuildLock,
    get:services.getRestorePlan || store.getRestorePlan,
    start:services.startPlan || store.startPlan,
    planStatus:services.setPlanStatus || store.setPlanStatus,
    actionStatus:services.setActionStatus || store.setActionStatus,
    applied:services.commitApplied || store.commitApplied,
    capture:services.captureGuildSnapshot || captureGuildSnapshot,
    now:services.now || Date.now,
    membership:services.readMembershipSettings || readMembershipSettings,
  };
}

async function ownerGuild(guild,actorId) {
  if (!guild?.id || typeof guild.fetch!=='function') throw new Error('Fresh guild ownership cannot be verified');
  const fresh=await guild.fetch();
  if (!fresh || fresh.id!==guild.id || fresh.ownerId!==actorId) throw new Error('Only the current server owner can execute recovery');
  return fresh;
}

function assertRecord(record,guildId,planId) {
  if (!record || record.id!==planId || record.guildId!==guildId || record.plan?.guildId!==guildId)
    throw new Error('Restore plan not found in this server');
  if (!Array.isArray(record.plan.actions) || !Array.isArray(record.actions) || !Array.isArray(record.mappings))
    throw new Error('Restore plan state is malformed');
  if (record.plan.actions.length>2001 || record.actions.length>2001 || record.mappings.length>2000)
    throw new Error('Restore plan exceeds the supported action budget');
  if (new Set(record.actions.map(row=>row.id)).size!==record.actions.length ||
      new Set(record.plan.actions.map(action=>action.id)).size!==record.plan.actions.length)
    throw new Error('Restore plan contains duplicate action identities');
}

function summary(record,processed=0,message='') {
  const counts={};
  for (const row of record.actions) counts[row.status]=(counts[row.status] || 0)+1;
  return {planId:record.id,status:record.status,counts,processed,message};
}

function mappingIndex(record) {
  const result=new Map();
  for (const mapping of record.mappings) {
    if (!['role','channel'].includes(mapping.kind)) throw new PreflightError('Invalid restore mapping kind','conflict');
    const mapKey=key(mapping.kind,mapping.oldId);
    if (result.has(mapKey)) throw new PreflightError('Duplicate restore mapping','conflict');
    result.set(mapKey,mapping);
  }
  return result;
}

/** Resolve saved identities only through the durable map; names never adopt objects. */
export function resolveRestoreAction(action,record,current) {
  if (!ACTIONS.has(action.kind)) throw new PreflightError('Unsupported recovery operation');
  const mappings=mappingIndex(record);
  const resolve=(kind,oldId)=>{
    if (!oldId) return null;
    const mapping=mappings.get(key(kind,oldId));
    if (!mapping?.newId || !['existing','created','applied'].includes(mapping.status))
      throw new PreflightError(`Unresolved ${kind} dependency ${oldId}`,'blocked',{unresolved:[{kind,oldId}]});
    const source=kind==='role'?current.roles:current.channels;
    if (!source.some(item=>item.id===mapping.newId))
      throw new PreflightError(`Mapped ${kind} ${mapping.newId} no longer exists`,'conflict');
    return mapping.newId;
  };
  for (const dependency of action.deps || []) resolve(dependency.kind,dependency.oldId);
  const after=structuredClone(action.after);
  let targetId=null;
  if (action.kind.endsWith('_update')) {
    targetId=action.objectType==='guild'?record.guildId:resolve(action.objectType,action.oldId);
  }
  if (action.objectType==='channel') {
    after.parentId=after.parentId?resolve('channel',after.parentId):null;
    if (after.parentId && !current.channels.some(channel=>channel.id===after.parentId && channel.type===4))
      throw new PreflightError('Mapped parent is not a category','conflict');
    after.permissionOverwrites=after.permissionOverwrites.map(overwrite=>({
      ...overwrite,id:overwrite.type===0?resolve('role',overwrite.id):overwrite.id
    })).sort((left,right)=>left.type-right.type||left.id.localeCompare(right.id));
  }
  if (action.objectType==='guild') {
    after.afkChannelId=after.afkChannelId?resolve('channel',after.afkChannelId):null;
    after.systemChannelId=after.systemChannelId?resolve('channel',after.systemChannelId):null;
  }
  return {targetId,after};
}

function stateOf(current,objectType,targetId) {
  if (objectType==='guild') return guildState(current.guild);
  const object=(objectType==='role'?current.roles:current.channels).find(item=>item.id===targetId);
  if (!object) return null;
  return objectType==='role'?roleState(object):channelState(object);
}

function newlyDangerousOverwrites(after,before) {
  const old=new Map((before?.permissionOverwrites || []).map(overwrite=>[`${overwrite.type}:${overwrite.id}`,overwrite]));
  const next=new Set(after.permissionOverwrites.map(overwrite=>`${overwrite.type}:${overwrite.id}`));
  return after.permissionOverwrites.some(overwrite=>{
    const previous=old.get(`${overwrite.type}:${overwrite.id}`);
    const added=permissionBits(overwrite.allow)&~permissionBits(previous?.allow);
    const removedDeny=permissionBits(previous?.deny)&~permissionBits(overwrite.deny);
    return ((added|removedDeny)&DANGEROUS_PERMISSIONS)!==0n;
  }) || [...old].some(([id,overwrite])=>!next.has(id)&&(permissionBits(overwrite.deny)&DANGEROUS_PERMISSIONS)!==0n);
}

function belowBot(role,me) {
  if (typeof role.comparePositionTo==='function') return role.comparePositionTo(me.roles.highest)<0;
  if (typeof me.roles?.highest?.comparePositionTo==='function') return me.roles.highest.comparePositionTo(role)>0;
  return Number.isSafeInteger(role.position) && Number.isSafeInteger(me.roles?.highest?.position) && role.position<me.roles.highest.position;
}

async function preflight(guild,action,record,current,resolved) {
  if (current.guildId!==guild.id || current.guildId!==record.guildId) throw new PreflightError('Live state belongs to another server','conflict');
  const {after,targetId}=resolved;
  const live=targetId?stateOf(current,action.objectType,targetId):null;
  if (action.kind.endsWith('_create')) {
    const present=(action.objectType==='role'?current.roles:current.channels).some(object=>object.id===action.oldId);
    if (present) throw new PreflightError('The original object is present; create identity changed since planning','conflict');
  } else if (!live || !action.before || !same(live,action.before)) {
    throw new PreflightError('Configuration changed after the plan was reviewed','conflict');
  }
  const me=await guild.members.fetchMe({force:true});
  if (!me?.permissions?.has || !me.roles?.highest) throw new PreflightError('Current bot permissions are unavailable');
  if (action.objectType==='role') {
    if (!me.permissions.has(Permission.ManageRoles)) throw new PreflightError('Bot needs Manage Roles');
    if (action.oldId===guild.id) throw new PreflightError('@everyone cannot be modified by recovery');
    if (targetId) {
      const role=guild.roles.cache?.get(targetId) || await guild.roles.fetch(targetId,{force:true});
      if (!role || role.managed || !role.editable || !belowBot(role,me)) throw new PreflightError('Role is managed, uneditable, or not below the bot');
    }
    const dangerous=(permissionBits(after.permissions)&~permissionBits(live?.permissions))&DANGEROUS_PERMISSIONS;
    if (dangerous!==0n && record.plan.options?.allowPrivileged!==true) throw new PreflightError('Privileged role restoration was not approved');
  } else if (action.objectType==='channel') {
    const everyone=current.roles.find(role=>role.id===guild.id);
    if (!everyone || (permissionBits(everyone.permissions)&Permission.Administrator)!==0n)
      throw new PreflightError('@everyone has Administrator or its permissions are unavailable; channel privacy needs manual review');
    if (!me.permissions.has([Permission.ManageChannels,Permission.ManageRoles]))
      throw new PreflightError('Bot needs Manage Channels and Manage Roles to restore privacy overwrites');
    if (live && live.type!==after.type) throw new PreflightError('Channel type changed; recovery cannot convert it','conflict');
    if ([...(after.permissionOverwrites || []),...(live?.permissionOverwrites || [])].some(overwrite=>overwrite.type===1) &&
        record.plan.options?.allowMemberOverwrites!==true) throw new PreflightError('Member-specific overwrites were not approved');
    if (newlyDangerousOverwrites(after,live) && record.plan.options?.allowPrivileged!==true)
      throw new PreflightError('Dangerous channel permission changes were not approved');
  } else {
    if (!me.permissions.has(Permission.ManageGuild)) throw new PreflightError('Bot needs Manage Server');
    const systemFlags=permissionBits(after.systemChannelFlags);
    if (systemFlags<0n || systemFlags>0xffff_ffffn) throw new PreflightError('System channel flags exceed the supported Discord field range');
    if ((after.verificationLevel<live.verificationLevel || after.explicitContentFilter<live.explicitContentFilter) &&
        record.plan.options?.allowSecurityDowngrade!==true) throw new PreflightError('Lowering server safety settings was not approved');
  }
  return {live,me};
}

const tagKey = tag => fingerprint({name:tag.name,moderated:tag.moderated===true,
  emojiId:tag.emojiId ?? tag.emoji?.id ?? null,emojiName:tag.emojiName ?? tag.emoji?.name ?? null});

/** SDK payload conversion preserves all planned denies and never changes ordering. */
export function restorePayload(action,after,rawCurrent=null) {
  if (action.objectType==='role') return {...after,permissions:BigInt(after.permissions)};
  if (action.objectType==='guild') {
    const payload={...after,afkChannel:after.afkChannelId,systemChannel:after.systemChannelId,
      systemChannelFlags:Number(after.systemChannelFlags)};
    delete payload.afkChannelId;delete payload.systemChannelId;
    return payload;
  }
  const payload={...after,parent:after.parentId,
    permissionOverwrites:after.permissionOverwrites.map(overwrite=>({...overwrite,allow:BigInt(overwrite.allow),deny:BigInt(overwrite.deny)}))};
  delete payload.parentId;
  if (action.kind==='channel_update') delete payload.type;
  for (const field of ['defaultAutoArchiveDuration','bitrate','videoQualityMode','defaultForumLayout'])
    if (payload[field]===null) delete payload[field];
  if (Array.isArray(payload.availableTags)) {
    const used=new Set();
    payload.availableTags=payload.availableTags.map(tag=>{
      const saved=(rawCurrent?.availableTags || []).find(item=>!used.has(item.id)&&tagKey(item)===tagKey(tag));
      if (saved?.id) used.add(saved.id);
      return {...(saved?.id?{id:saved.id}:{}),name:tag.name,moderated:tag.moderated,
        emoji:tag.emojiId?{id:tag.emojiId}:tag.emojiName?{name:tag.emojiName}:null};
    });
  }
  if (payload.defaultReactionEmoji) payload.defaultReactionEmoji={id:payload.defaultReactionEmoji.emojiId,name:payload.defaultReactionEmoji.emojiName};
  return payload;
}

async function mutate(guild,action,after,targetId,current,reason) {
  const rawCurrent=action.objectType==='channel'?current.channels.find(channel=>channel.id===targetId):null;
  const payload=restorePayload(action,after,rawCurrent);
  let response;
  if (action.kind==='role_create') response=await guild.roles.create({...payload,reason});
  else if (action.kind==='role_update') response=await guild.roles.edit(targetId,{...payload,reason});
  else if (action.kind==='channel_create') response=await guild.channels.create({...payload,reason});
  else if (action.kind==='channel_update') response=await guild.channels.edit(targetId,{...payload,reason});
  else response=await guild.edit({...payload,reason});
  const id=action.objectType==='guild'?guild.id:response?.id;
  if (typeof id!=='string' || !/^\d{16,22}$/.test(id) || (targetId && id!==targetId))
    throw new Error('Discord returned an unexpected recovery target identity');
  return id;
}

async function markReview(methods,db,record,row,error,targetId=null) {
  const errorText=safeError(error);
  await methods.actionStatus(db,record.guildId,record.id,row.id,'review',{targetId,error:errorText});
  await methods.planStatus(db,record.guildId,record.id,'review');
}

async function completedStatus(methods,db,record) {
  if (record.actions.some(row=>['running','review'].includes(row.status))) {
    if (record.status!=='review') await methods.planStatus(db,record.guildId,record.id,'review');
    record.status='review';return;
  }
  if (record.actions.every(row=>TERMINAL.has(row.status))) {
    if (record.status!=='completed') await methods.planStatus(db,record.guildId,record.id,'completed');
    record.status='completed';
  }
}

export async function executeRestorePlan(guild,planId,actorId,keyring,{limit=5,services={}}={}) {
  if (!Number.isSafeInteger(limit) || limit<1 || limit>10) throw new Error('Recovery batch must contain 1–10 actions');
  const methods=api(services);let processed=0,last;
  for (let batch=0;batch<limit;batch++) {
    const result=await methods.lock(guild.id,async db=>{
      const fresh=await ownerGuild(guild,actorId);
      const record=await methods.get(db,guild.id,planId,keyring);assertRecord(record,guild.id,planId);
      if (['cancelled','expired','completed'].includes(record.status)) return {stop:true,record};
      const uncertain=record.actions.filter(row=>['running','review'].includes(row.status));
      if (uncertain.length) {
        for (const row of uncertain) if (row.status==='running')
          await methods.actionStatus(db,guild.id,planId,row.id,'review',{targetId:row.targetId,error:'Previous Discord request has an uncertain outcome; owner reconciliation required'});
        await methods.planStatus(db,guild.id,planId,'review');record.status='review';
        return {stop:true,record,message:'Uncertain requests require owner reconciliation; no request was repeated.'};
      }
      if (methods.now()>=Number(record.expiresAt ?? record.plan.expiresAt)) {
        await methods.planStatus(db,guild.id,planId,'expired');record.status='expired';
        return {stop:true,record,message:'Plan expired; capture current state and review a new plan.'};
      }
      const row=[...record.actions].sort((a,b)=>a.ordinal-b.ordinal).find(item=>item.status==='planned');
      if (!row) {await completedStatus(methods,db,record);return {stop:true,record};}
      const action=record.plan.actions.find(item=>item.id===row.id);
      if (!action || action.status!=='planned') throw new Error('Restore action does not match the reviewed plan');
      if (record.status==='draft') await methods.start(db,guild.id,planId,actorId);
      let current,resolved;
      try {
        current=await methods.capture(fresh,actorId,{now:methods.now()});
        if (fresh.ownerId!==actorId) throw new Error('Server ownership changed during recovery');
        resolved=resolveRestoreAction(action,record,current);
        try {assertMembershipRestoreSafety(action,await methods.membership(db,guild.id),record,resolved.after,current);}
        catch(error) {throw new PreflightError(error.message,'blocked');}
        await preflight(fresh,action,record,current,resolved);
      } catch (error) {
        if (!(error instanceof PreflightError)) throw error;
        await methods.actionStatus(db,guild.id,planId,row.id,error.status,{error:safeError(error),details:error.details});
        return {stop:false,record,processed:1};
      }
      // This durable transition must complete before the first Discord write.
      await methods.actionStatus(db,guild.id,planId,row.id,'running',{targetId:resolved.targetId});
      let targetId=resolved.targetId;
      try {
        targetId=await mutate(fresh,action,resolved.after,targetId,current,reasonFor(planId,row.id));
        const actual=await methods.capture(fresh,actorId,{now:methods.now()});
        if (!same(stateOf(actual,action.objectType,targetId),resolved.after))
          throw new Error('Discord recovery result does not match the reviewed configuration');
        await methods.applied(db,guild.id,planId,row.id,{targetId,
          mapping:action.objectType==='guild'?null:{kind:action.objectType,oldId:action.oldId,newId:targetId},
          details:{confirmedFingerprint:fingerprint(resolved.after),positionsRestored:false}},keyring);
        return {stop:false,record,processed:1};
      } catch (error) {
        await markReview(methods,db,record,row,error,targetId);
        return {stop:true,record,processed:1,message:'Recovery outcome needs manual review; it will not be retried automatically.'};
      }
    },{priority:20});
    processed+=result.processed || 0;last=result;
    if (result.stop) break;
  }
  return methods.lock(guild.id,async db=>{
    await ownerGuild(guild,actorId);
    const record=await methods.get(db,guild.id,planId,keyring);assertRecord(record,guild.id,planId);
    if (!['cancelled','expired'].includes(record.status)) await completedStatus(methods,db,record);
    const message=last?.message || (record.status==='completed'
      ? 'Recovery batch is complete. Review blocked/conflicted objects and reference mappings before releasing the hold.'
      : 'Batch saved. Review the report and explicitly execute another batch to continue.');
    return summary(record,processed,message);
  },{priority:20});
}

export async function reconcileRestoreAction(guild,planId,actionId,targetId,actorId,keyring,services={}) {
  const methods=api(services);
  return methods.lock(guild.id,async db=>{
    const fresh=await ownerGuild(guild,actorId);
    const record=await methods.get(db,guild.id,planId,keyring);assertRecord(record,guild.id,planId);
    if (['cancelled','expired'].includes(record.status)) throw new Error('This plan no longer permits reconciliation');
    const row=record.actions.find(item=>item.id===actionId),action=record.plan.actions.find(item=>item.id===actionId);
    if (!row || !action || !['running','review'].includes(row.status)) throw new Error('Only uncertain recorded actions can be reconciled');
    if (!/^\d{16,22}$/.test(targetId || '')) throw new Error('A valid exact target ID is required');
    const current=await methods.capture(fresh,actorId,{now:methods.now()});
    const resolved=resolveRestoreAction(action,record,current);
    assertMembershipRestoreSafety(action,await methods.membership(db,guild.id),record,resolved.after,current);
    if (action.kind.endsWith('_update') && targetId!==resolved.targetId) throw new Error('Update target identity does not match the reviewed plan');
    const actual=stateOf(current,action.objectType,targetId);
    if (!actual || !same(actual,resolved.after)) throw new Error('Target configuration does not match the reviewed action');
    const me=await fresh.members.fetchMe({force:true});
    if (!me.permissions.has(Permission.ViewAuditLog)) throw new Error('View Audit Log is required to corroborate recovery');
    if (action.objectType==='role') {
      const role=fresh.roles.cache?.get(targetId) || await fresh.roles.fetch(targetId,{force:true});
      if (targetId===fresh.id || !role || role.managed || !role.editable || !belowBot(role,me))
        throw new Error('The recorded role cannot be safely reconciled');
    }
    const audit=await fresh.fetchAuditLogs({type:AUDIT_ACTION[action.kind],limit:50});
    const entries=audit?.entries?.values?[...audit.entries.values()]:[];
    const now=methods.now();
    const matching=entries.find(entry=>(entry.executorId ?? entry.executor?.id)===fresh.client.user.id &&
      (entry.targetId ?? entry.target?.id)===targetId && entry.action===AUDIT_ACTION[action.kind] &&
      (entry.reason===reasonFor(planId,actionId) || entry.reason===`Sentinel recovery ${planId} ${actionId}`) && Number.isSafeInteger(entry.createdTimestamp) &&
      entry.createdTimestamp>=Number(record.createdAt ?? record.plan.createdAt)-5000 &&
      entry.createdTimestamp<=Math.min(now+30_000,Number(record.expiresAt ?? record.plan.expiresAt)+30_000));
    if (!matching) throw new Error('No matching bot audit record corroborates this exact recovery target');
    await methods.applied(db,fresh.id,planId,actionId,{targetId,
      mapping:action.objectType==='guild'?null:{kind:action.objectType,oldId:action.oldId,newId:targetId},
      details:{confirmedFingerprint:fingerprint(resolved.after),reconciledBy:actorId,auditEntryId:matching.id,positionsRestored:false}},keyring);
    const updated=await methods.get(db,fresh.id,planId,keyring);
    if (updated.actions.some(item=>['running','review'].includes(item.status))) await methods.planStatus(db,fresh.id,planId,'review');
    else if (updated.actions.some(item=>item.status==='planned')) await methods.planStatus(db,fresh.id,planId,'running');
    else await methods.planStatus(db,fresh.id,planId,'completed');
    return {planId,actionId,targetId,status:'applied',message:'Exact target and bot audit record corroborated; mapping saved. Review before continuing.'};
  },{priority:20});
}
