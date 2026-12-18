import {AuditLogEvent} from 'discord.js';
import {getRestorePlan} from './store.js';
import {DANGEROUS_PERMISSIONS} from '../discord/defense-adapter.js';

const UUID='[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
const REASON=new RegExp(`^Spectrum Security recovery (${UUID}) (${UUID})$`,'i');
const SNOWFLAKE=/^[1-9]\d{15,21}$/;
const PERMISSIONS=(1n<<128n)-1n;
const ROLE_FIELDS=new Set(['name','color','hoist','mentionable','permissions']);
const OVERWRITE_FIELDS=new Set(['id','type','allow','deny']);
const OVERWRITE_ACTIONS=new Set([AuditLogEvent.ChannelOverwriteCreate,AuditLogEvent.ChannelOverwriteUpdate,AuditLogEvent.ChannelOverwriteDelete]);

function bits(value) {
  if(typeof value==='number'&&(!Number.isSafeInteger(value)||value<0))return null;
  if(!['string','bigint','number'].includes(typeof value)||!/^\d{1,39}$/.test(String(value)))return null;
  const parsed=BigInt(value);return parsed<=PERMISSIONS?parsed:null;
}
function changeMap(changes,allowed) {
  if(!Array.isArray(changes)||!changes.length||changes.length>16)return null;
  const map=new Map();
  for(const change of changes) {
    if(!change||typeof change.key!=='string'||!allowed.has(change.key)||map.has(change.key))return null;
    map.set(change.key,change);
  }
  return map;
}
function equalBits(value,expected) {
  const left=bits(value),right=bits(expected);return left!==null&&right!==null&&left===right;
}
function rawTarget(entry) {return entry.targetId ?? entry.target?.id;}
function rawExecutor(entry) {return entry.executorId ?? entry.executor?.id;}

function roleUpdateMatches(event,entry,action,record) {
  if(event.kind!=='privilege_grant'||action.kind!=='role_update'||!action.before||!action.after)return false;
  const changes=changeMap(entry.changes,ROLE_FIELDS);
  const permissions=changes?.get('permissions');
  if(!permissions||!Object.hasOwn(permissions,'old')||!Object.hasOwn(permissions,'new')||
      !equalBits(permissions.old,action.before.permissions)||!equalBits(permissions.new,action.after.permissions))return false;
  const before=bits(action.before.permissions),after=bits(action.after.permissions);
  if(before===null||after===null||before===after)return false;
  if(((after&~before)&DANGEROUS_PERMISSIONS)!==0n&&record.plan.options?.allowPrivileged!==true)return false;
  for(const [key,change] of changes) {
    if(!Object.hasOwn(change,'old')||!Object.hasOwn(change,'new'))return false;
    if(key==='permissions')continue;
    if(!Object.hasOwn(action.before,key)||!Object.hasOwn(action.after,key)||
        change.old!==action.before[key]||change.new!==action.after[key]||change.old===change.new)return false;
  }
  return true;
}

function mappedAfterOverwrites(record,action) {
  if(!Array.isArray(action.after?.permissionOverwrites))return null;
  const mapped=[];
  for(const overwrite of action.after.permissionOverwrites) {
    if(!overwrite||![0,1].includes(overwrite.type)||typeof overwrite.id!=='string')return null;
    let id=overwrite.id;
    if(overwrite.type===0) {
      const mapping=record.mappings.filter(item=>item.kind==='role'&&item.oldId===overwrite.id);
      if(mapping.length!==1||!['existing','created'].includes(mapping[0].status)||
          typeof mapping[0].newId!=='string'||!SNOWFLAKE.test(mapping[0].newId))return null;
      // Existing IDs are authenticated in the original plan. A plain mapping
      // must not redirect an existing role to a different, unrelated role.
      const original=record.plan.mappings?.find(item=>item.kind==='role'&&item.oldId===overwrite.id);
      if(mapping[0].status==='existing'&&(!original||original.status!=='existing'||original.newId!==mapping[0].newId))return null;
      if(mapping[0].status==='created') {
        const created=record.actions.find(item=>item.kind==='role_create'&&item.oldId===overwrite.id&&
          item.status==='applied'&&item.targetId===mapping[0].newId);
        const planned=created&&record.plan.actions.find(item=>item.id===created.id&&item.kind==='role_create'&&item.oldId===overwrite.id&&item.status==='planned');
        if(!planned)return null;
      }
      id=mapping[0].newId;
    }
    if(!SNOWFLAKE.test(id)||bits(overwrite.allow)===null||bits(overwrite.deny)===null)return null;
    mapped.push({...overwrite,id});
  }
  return mapped;
}
function typeValue(value) {
  if(value===0||value==='0'||value==='role')return 0;
  if(value===1||value==='1'||value==='member')return 1;
  return null;
}
function identityChange(change,before,after,action,parser=value=>value) {
  if(action===AuditLogEvent.ChannelOverwriteCreate) {
    if(!Object.hasOwn(change,'new')||parser(change.new)!==after)return false;
    return !Object.hasOwn(change,'old')||change.old===null||change.old===undefined;
  }
  if(action===AuditLogEvent.ChannelOverwriteDelete) {
    if(!Object.hasOwn(change,'old')||parser(change.old)!==before)return false;
    return !Object.hasOwn(change,'new')||change.new===null||change.new===undefined;
  }
  return Object.hasOwn(change,'old')&&Object.hasOwn(change,'new')&&parser(change.old)===before&&parser(change.new)===after;
}
function bitChange(change,before,after,action) {
  if(action===AuditLogEvent.ChannelOverwriteCreate) {
    return Object.hasOwn(change,'new')&&equalBits(change.new,after)&&
      (!Object.hasOwn(change,'old')||equalBits(change.old,'0'));
  }
  if(action===AuditLogEvent.ChannelOverwriteDelete) {
    return Object.hasOwn(change,'old')&&equalBits(change.old,before)&&
      (!Object.hasOwn(change,'new')||equalBits(change.new,'0'));
  }
  return Object.hasOwn(change,'old')&&Object.hasOwn(change,'new')&&equalBits(change.old,before)&&equalBits(change.new,after);
}
function overwriteMatches(event,entry,action,record) {
  if(!['permission_overwrite','gate_overwrite_removed'].includes(event.kind)||action.kind!=='channel_update'||
      !Array.isArray(action.before?.permissionOverwrites))return false;
  const changes=changeMap(entry.changes,OVERWRITE_FIELDS);if(!changes)return false;
  const overwriteId=entry.extra?.id ?? entry.options?.id;
  if(typeof overwriteId!=='string'||!SNOWFLAKE.test(overwriteId)||
      (event.details.overwriteId!==undefined&&event.details.overwriteId!==overwriteId))return false;
  const after=mappedAfterOverwrites(record,action);if(!after)return false;
  const previous=action.before.permissionOverwrites.filter(item=>item.id===overwriteId),next=after.filter(item=>item.id===overwriteId);
  if(previous.length>1||next.length>1)return false;
  const old=previous[0]||null,fresh=next[0]||null;
  if(entry.action===AuditLogEvent.ChannelOverwriteCreate&&(!fresh||old))return false;
  if(entry.action===AuditLogEvent.ChannelOverwriteDelete&&(!old||fresh))return false;
  if(entry.action===AuditLogEvent.ChannelOverwriteUpdate&&(!old||!fresh||old.type!==fresh.type))return false;
  const type=(fresh||old)?.type;if(![0,1].includes(type))return false;
  const providedType=entry.options?.type ?? entry.extra?.type;
  if(providedType!==undefined&&typeValue(providedType)!==type)return false;
  if(type===1&&record.plan.options?.allowMemberOverwrites!==true)return false;
  const before={allow:old?.allow??'0',deny:old?.deny??'0'},desired={allow:fresh?.allow??'0',deny:fresh?.deny??'0'};
  const oldAllow=bits(before.allow),oldDeny=bits(before.deny),newAllow=bits(desired.allow),newDeny=bits(desired.deny);
  if([oldAllow,oldDeny,newAllow,newDeny].includes(null)||oldAllow===newAllow&&oldDeny===newDeny)return false;
  const dangerous=((newAllow&~oldAllow)|(oldDeny&~newDeny))&DANGEROUS_PERMISSIONS;
  if(dangerous!==0n&&record.plan.options?.allowPrivileged!==true)return false;
  for(const [field,change] of changes) {
    if(['allow','deny'].includes(field)) {
      if(!bitChange(change,before[field],desired[field],entry.action))return false;
    } else if(field==='id') {
      if(!identityChange(change,overwriteId,overwriteId,entry.action))return false;
    } else if(!identityChange(change,type,type,entry.action,typeValue))return false;
  }
  // Missing proof of a changed permission field is not an exemption. Discord
  // may omit fields; such entries remain evidence for ordinary detection.
  for(const field of ['allow','deny']) if(!equalBits(before[field],desired[field])&&!changes.has(field))return false;
  return true;
}

/** A reason string is never authority: require the authenticated approved plan
 * and a narrow, matching running/applied action journal before suppressing an
 * own-bot audit entry caused by recovery. Caller holds the shared guild lock. */
export async function isExpectedRecoveryAudit(event,entry,db,keyring,services={}) {
  if(!keyring||event?.details?.selfExecutor!==true||typeof event.actorId!=='string'||!SNOWFLAKE.test(event.actorId)||
      typeof event.guildId!=='string'||!SNOWFLAKE.test(event.guildId)||typeof entry?.id!=='string'||event.id!==`audit:${entry.id}`||
      event.details.auditAction!==entry.action||rawExecutor(entry)!==event.actorId||rawTarget(entry)!==event.targetId||
      !Number.isSafeInteger(entry.createdTimestamp)||entry.createdTimestamp<1||event.occurredAt!==entry.createdTimestamp||
      typeof entry.reason!=='string')return false;
  const match=REASON.exec(entry.reason);if(!match)return false;
  if(entry.action!==AuditLogEvent.RoleUpdate&&!OVERWRITE_ACTIONS.has(entry.action))return false;
  let record;
  try {record=await (services.getRestorePlan||getRestorePlan)(db,event.guildId,match[1],keyring);}
  catch(error) {if(error?.message==='Restore plan not found in this server')return false;throw error;}
  if(!record||record.id!==match[1]||record.guildId!==event.guildId||record.plan?.version!==1||record.plan.guildId!==event.guildId||
      !['running','review','completed'].includes(record.status)||!Array.isArray(record.actions)||!Array.isArray(record.plan.actions)||
      !Array.isArray(record.mappings))return false;
  const rows=record.actions.filter(action=>action.id===match[2]);
  const descriptions=record.plan.actions.filter(action=>action.id===match[2]);
  if(rows.length!==1||descriptions.length!==1)return false;
  const row=rows[0],action=descriptions[0];
  if(!['running','applied'].includes(row.status)||action.status!=='planned'||row.kind!==action.kind||row.oldId!==action.oldId||
      !Number.isSafeInteger(row.updatedAt)||Math.abs(row.updatedAt-entry.createdTimestamp)>30_000||
      (row.targetId||action.oldId)!==event.targetId)return false;
  if(entry.action===AuditLogEvent.RoleUpdate)return roleUpdateMatches(event,entry,action,record);
  return overwriteMatches(event,entry,action,record);
}
