import {PermissionFlagsBits as P} from 'discord.js';
import {SAFE_VERIFIED_PERMISSIONS} from '../discord/membership-policy.js';

const mask=names=>names.reduce((value,name)=>value|(P[name]||0n),0n);
export const UNVERIFIED_DENY=mask(['ViewChannel','SendMessages','SendMessagesInThreads','AddReactions','Connect']);
export const QUARANTINE_DENY=mask(['ViewChannel','SendMessages','SendMessagesInThreads','CreatePublicThreads','CreatePrivateThreads',
  'AddReactions','Connect','UseApplicationCommands','UseEmbeddedActivities','SendVoiceMessages','SendPolls']);
const permissions=value=>BigInt(value||'0');
function roleId(record,id) {
  return record?.mappings?.find(row=>row.kind==='role'&&row.oldId===id&&row.newId)?.newId||id;
}
function isQuarantineInfo(action,settings,record) {
  if(action.objectType!=='channel'||!settings.quarantine_channel_id)return false;
  const target=record?.mappings?.find(row=>row.kind==='channel'&&row.oldId===action.oldId&&row.newId)?.newId||action.oldId;
  return action.oldId===settings.quarantine_channel_id||target===settings.quarantine_channel_id;
}
function reason(action,settings,record=null) {
  if(isQuarantineInfo(action,settings,record))
    return 'Rebuild the quarantine information channel through /security quarantine-setup; historical ACLs cannot replace its private setup';
  if(action.objectType==='role') {
    const is=field=>settings[field]&&(action.oldId===settings[field]||roleId(record,action.oldId)===settings[field]);
    if((is('unverified_role_id')||is('quarantine_role_id'))&&permissions(action.after.permissions)!==0n)
      return 'Recovery cannot add powers to an Unverified or Quarantined role';
    if(is('verified_role_id')&&(permissions(action.after.permissions)&~SAFE_VERIFIED_PERMISSIONS)!==0n)
      return 'Recovery cannot turn the verification reward role into a privileged role';
  }
  if(action.objectType==='channel') {
    if((settings.enabled&&!settings.unverified_role_id)||(settings.quarantine_enabled&&!settings.quarantine_role_id))
      return 'Enabled membership restrictions have an incomplete role configuration; repair it before restoring channels';
    const protectedIds=[settings.unverified_role_id,settings.verified_role_id,settings.quarantine_role_id].filter(Boolean).map(id=>roleId(record,id));
    if(action.after.permissionOverwrites.some(row=>row.type===0&&protectedIds.includes(row.id)&&
        (permissions(row.allow)&~SAFE_VERIFIED_PERMISSIONS)!==0n)) return 'Recovery cannot add privileged channel grants to membership-control roles';
  }
  return null;
}

/** Current membership protections are part of the reviewed plan, including when
 * restoring a historical channel captured before those protections existed. */
export function preserveMembershipSafety(plan,current,settings) {
  if(!settings)return plan;
  const changed=[];
  for(const action of plan.actions) {
    if(action.status!=='planned')continue;
    const unsafe=reason(action,settings);
    if(unsafe) {action.status='blocked';action.reason=unsafe;continue;}
    if(action.objectType!=='channel')continue;
    const layers=[
      {enabled:settings.enabled,id:settings.unverified_role_id,except:settings.verification_channel_id,deny:UNVERIFIED_DENY,clear:false},
      {enabled:settings.quarantine_enabled,id:settings.quarantine_role_id,except:settings.quarantine_channel_id,deny:QUARANTINE_DENY,clear:true}
    ];
    for(const layer of layers) {
      if(!layer.enabled||!layer.id||action.oldId===layer.except)continue;
      let mapping=plan.mappings.find(row=>row.kind==='role'&&row.oldId===layer.id);
      if(!mapping) {
        if(!current.roles.some(role=>role.id===layer.id)) {
          action.status='blocked';action.reason='Current membership restriction role is unavailable; restore that role first';break;
        }
        mapping={kind:'role',oldId:layer.id,newId:layer.id,status:'existing'};plan.mappings.push(mapping);
      }
      if(!mapping.newId&&!plan.actions.some(row=>row.objectType==='role'&&row.oldId===layer.id&&row.status==='planned')) {
        action.status='blocked';action.reason='Current membership restriction role is an unresolved dependency';break;
      }
      let overwrite=action.after.permissionOverwrites.find(row=>row.type===0&&row.id===layer.id);
      if(!overwrite) {overwrite={id:layer.id,type:0,allow:'0',deny:'0'};action.after.permissionOverwrites.push(overwrite);}
      overwrite.allow=(layer.clear?0n:permissions(overwrite.allow)&~layer.deny).toString();
      overwrite.deny=(permissions(overwrite.deny)|layer.deny).toString();
      action.after.permissionOverwrites.sort((a,b)=>a.type-b.type||a.id.localeCompare(b.id));
      if(!action.deps.some(row=>row.kind==='role'&&row.oldId===layer.id)) action.deps.push({kind:'role',oldId:layer.id});
      changed.push(action.oldId);
    }
  }
  if(changed.length) plan.warnings.push('Current Unverified/Quarantined isolation overwrites are preserved in the dry run, even if absent from the historical snapshot.');
  return plan;
}
export async function readMembershipSettings(db,guildId) {
  const [[row]]=await db.execute(`SELECT enabled,unverified_role_id,verified_role_id,verification_channel_id,
    quarantine_enabled,quarantine_role_id,quarantine_channel_id FROM guild_security WHERE guild_id=?`,[guildId]);
  return row||null;
}
/** Recheck against current settings immediately before any restore mutation. */
export function assertMembershipRestoreSafety(action,settings,record,resolvedAfter,current=null) {
  if(!settings)return;
  const item={...action,after:resolvedAfter},unsafe=reason(item,settings,record);
  if(unsafe)throw new Error(unsafe);
  if(action.objectType!=='channel')return;
  if(current) {
    for(const [field,enabled] of [['unverified_role_id',settings.enabled],['quarantine_role_id',settings.quarantine_enabled],['verified_role_id',false]]) {
      if(!settings[field])continue;
      const id=roleId(record,settings[field]),role=current.roles.find(value=>value.id===id);
      if(!role&&enabled)throw new Error('Current membership restriction role is unavailable; restore that role first');
      if(role&&(field==='verified_role_id'?(permissions(role.permissions)&~SAFE_VERIFIED_PERMISSIONS)!==0n:permissions(role.permissions)!==0n))
        throw new Error('Current membership-control role has unsafe guild permissions; repair it before restoring channels');
    }
  }
  for(const layer of [
    {enabled:settings.enabled,id:settings.unverified_role_id,except:settings.verification_channel_id,deny:UNVERIFIED_DENY},
    {enabled:settings.quarantine_enabled,id:settings.quarantine_role_id,except:settings.quarantine_channel_id,deny:QUARANTINE_DENY}
  ]) {
    const except=record.mappings.find(row=>row.kind==='channel'&&row.oldId===layer.except)?.newId||layer.except;
    const target=record.mappings.find(row=>row.kind==='channel'&&row.oldId===action.oldId)?.newId||action.oldId;
    if(!layer.enabled||!layer.id||target===except)continue;
    const id=roleId(record,layer.id),overwrite=resolvedAfter.permissionOverwrites.find(row=>row.type===0&&row.id===id);
    if(!overwrite||(permissions(overwrite.deny)&layer.deny)!==layer.deny||(permissions(overwrite.allow)&layer.deny)!==0n)
      throw new Error('Membership restrictions changed after planning; create a new dry run instead of weakening isolation');
  }
}
