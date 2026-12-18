import {randomUUID} from 'node:crypto';
import {ChannelType,PermissionFlagsBits as P} from 'discord.js';
import {getPool,invalidateGuild} from '../db.js';
import {withGuildLock} from '../defense-lock.js';
import {DANGEROUS_PERMISSIONS} from '../discord/defense-adapter.js';
import {assertSafeChannelRoleOverwrites,isSafeVerifiedRole,SAFE_VERIFIED_PERMISSIONS} from '../discord/membership-policy.js';
import {redactSecrets} from '../core/secrets.js';
import {sendSecurityAlert} from '../alerts/dispatcher.js';
import {log} from '../logger.js';

const LOCK_NAMES=['ViewChannel','SendMessages','SendMessagesInThreads','CreatePublicThreads','CreatePrivateThreads',
  'AddReactions','Connect','UseApplicationCommands','UseEmbeddedActivities','SendVoiceMessages','SendPolls'];
const LOCK_MASK=LOCK_NAMES.reduce((mask,name)=>mask|(P[name]||0n),0n);
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const bits=value=>BigInt(value?.bitfield??value??0);
const parse=value=>typeof value==='string'?JSON.parse(value):value;
const safe=error=>String(redactSecrets(String(error?.message||error))).slice(0,250);
const list=value=>value?.values?[...value.values()]:[];
const sameGuild=(object,guildId)=>(object?.guildId??object?.guild?.id)===guildId;
const patchable=channel=>channel&&!channel.isThread?.()&&typeof channel.permissionOverwrites?.edit==='function';
const below=(member,me)=>Boolean(member.manageable&&member.roles?.highest&&me.roles?.highest&&member.roles.highest.comparePositionTo(me.roles.highest)<0);
const safeEmptyRole=(guild,role)=>Boolean(role&&sameGuild(role,guild.id)&&role.id!==guild.id&&role.editable&&!role.managed&&bits(role.permissions)===0n);
async function config(db,guildId) {const [[row]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[guildId]);return row||null;}
async function currentCase(db,guildId,userId) {
  const [[row]]=await db.execute('SELECT * FROM quarantined_members WHERE guild_id=? AND user_id=?',[guildId,userId]);
  if(!row)return null;
  const saved=parse(row.saved_roles),journal=parse(row.journal);
  if(!Array.isArray(saved)||saved.length>1000||!Array.isArray(journal)||journal.length>1200)throw new Error('Quarantine journal requires manual review');
  return {...row,saved_roles:saved,journal,member_joined_ms:Number(row.member_joined_ms),created_ms:Number(row.created_ms),updated_ms:Number(row.updated_ms)};
}
async function audit(db,guildId,actorId,type,details) {
  await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
    [guildId,actorId,type,JSON.stringify(redactSecrets(details))]);
}
async function notifyCase(guild,userId,caseId,status,services) {
  // Notification is best effort and cannot undo a durable quarantine state.
  if(!services.sendSecurityAlert&&guild.client?.isReady?.()!==true)return;
  try {
    await (services.sendSecurityAlert||sendSecurityAlert)(guild,'quarantine',
      `Spectrum Security quarantine: member ${userId}; case ${caseId}; status ${status}.`,
      {throttleKey:`quarantine:${caseId}:${status}`,throttleMs:60_000});
  } catch(error) {log('warn','quarantine_log_failed',{guildId:guild.id,userId,error:safe(error)});}
}
async function writeCase(db,row) {
  await db.execute(`INSERT INTO quarantined_members
    (guild_id,user_id,case_id,status,role_id,member_joined_ms,saved_roles,journal,source,created_ms,updated_ms)
    VALUES (?,?,?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE case_id=VALUES(case_id),status=VALUES(status),role_id=VALUES(role_id),
    member_joined_ms=VALUES(member_joined_ms),saved_roles=VALUES(saved_roles),journal=VALUES(journal),source=VALUES(source),updated_ms=VALUES(updated_ms)`,
    [row.guild_id,row.user_id,row.case_id,row.status,row.role_id,row.member_joined_ms,JSON.stringify(row.saved_roles),
      JSON.stringify(row.journal),row.source,row.created_ms,row.updated_ms]);
}
async function run(guildId,db,callback,services,priority=80) {
  return db?callback(db):(services.withGuildLock||withGuildLock)(guildId,callback,{priority});
}
async function owner(guild,actorId) {
  const fresh=await guild.fetch();
  if(!fresh||fresh.id!==guild.id||fresh.ownerId!==actorId)throw new Error('Only the current server owner may manage quarantine');
  return fresh;
}
async function fetchChannel(guild,id) {
  if(!id)return null;
  try {return await guild.channels.fetch(id,{force:true});}
  catch(error) {if(error.code===10003)return null;throw error;}
}
function infoOverwrites(guild,me,roleId,actorId) {
  return [
    {id:guild.id,deny:[P.ViewChannel,...LOCK_NAMES.filter(name=>name!=='ViewChannel').map(name=>P[name]).filter(Boolean)]},
    {id:me.id,allow:[P.ViewChannel,P.SendMessages,P.ReadMessageHistory]},
    {id:actorId,allow:[P.ViewChannel,P.SendMessages,P.ReadMessageHistory]},
    {id:roleId,allow:[P.ViewChannel,P.ReadMessageHistory],deny:LOCK_NAMES.filter(name=>name!=='ViewChannel').map(name=>P[name]).filter(Boolean)}
  ];
}
function qDenied(channel,roleId) {
  const overwrite=channel.permissionOverwrites?.cache?.get(roleId);
  return Boolean(overwrite&&bits(overwrite.allow)===0n&&(bits(overwrite.deny)&LOCK_MASK)===LOCK_MASK);
}

/** A single-target overwrite edit never replaces unrelated role/member ACLs. */
export async function protectQuarantineChannel(channel,settings,{db=null,services={}}={}) {
  const roleId=settings?.quarantine_role_id;
  if(!roleId||!patchable(channel)||channel.id===settings.quarantine_channel_id)return 'skipped';
  if(!sameGuild(channel,settings.guild_id??channel.guild.id))throw new Error('Quarantine channel belongs to another server');
  if(qDenied(channel,roleId))return 'already';
  const connection=db||(services.getPool||getPool)();
  const old=channel.permissionOverwrites?.cache?.get(roleId);
  await audit(connection,channel.guild.id,null,'quarantine_channel_planned',{channelId:channel.id,roleId,
    previousAllow:String(bits(old?.allow)),previousDeny:String(bits(old?.deny))});
  // Clear every currently-known allow bit before adding the isolation denies.
  // Unknown future grants fail the final ACL audit rather than being trusted.
  const overwrite=Object.fromEntries(Object.keys(P).map(name=>[name,null]));
  for(const name of LOCK_NAMES)if(P[name])overwrite[name]=false;
  await channel.permissionOverwrites.edit(roleId,overwrite,{reason:'Spectrum Security: quarantine access isolation'});
  await audit(connection,channel.guild.id,null,'quarantine_channel_applied',{channelId:channel.id,roleId});
  return 'protected';
}

/** Production setup releases the guild lock between individual channel writes. */
export async function setupQuarantine(guild,actorId,db=null,services={}) {
  const now=services.now||Date.now;
  const initialized=await run(guild.id,db,async connection=>{
    const fresh=await owner(guild,actorId),settings=await config(connection,guild.id);
    if(!settings)throw new Error('Initialize the join gate before quarantine setup');
    const me=await fresh.members.fetchMe({force:true}),roles=await fresh.roles.fetch();
    if(!me.permissions.has([P.ManageRoles,P.ManageChannels]))throw new Error('Bot needs Manage Roles and Manage Channels');
    const everyone=roles.get(guild.id);
    if(!everyone||(bits(everyone.permissions)&P.Administrator)!==0n)throw new Error('@everyone Administrator prevents quarantine isolation; fix it manually first');
    let role=settings.quarantine_role_id?roles.get(settings.quarantine_role_id):null;
    let info=await fetchChannel(fresh,settings.quarantine_channel_id);
    const [[previous]]=await connection.execute(`SELECT details FROM security_events WHERE guild_id=?
      AND event_type='quarantine_setup_progress' ORDER BY id DESC LIMIT 1`,[guild.id]);
    const phase=previous?parse(previous.details)?.phase:null;
    if((!role&&['role_creating','role_uncertain'].includes(phase))||(!info&&['info_creating','info_uncertain'].includes(phase)))
      throw new Error('An earlier setup request has an uncertain outcome. Review its Discord audit record and saved IDs before retrying');
    if(role&&(!safeEmptyRole(fresh,role)||[settings.unverified_role_id,settings.verified_role_id].includes(role.id)))
      throw new Error('Quarantine role must be distinct, editable, unmanaged and have zero guild permissions');
    if(info&&(!sameGuild(info,guild.id)||info.type!==ChannelType.GuildText||info.id===settings.verification_channel_id))throw new Error('Configured quarantine channel is incompatible');
    const setupId=randomUUID();
    await connection.execute('UPDATE guild_security SET quarantine_enabled=0 WHERE guild_id=?',[guild.id]);invalidateGuild(guild.id);
    if(!role) {
      await audit(connection,guild.id,actorId,'quarantine_setup_progress',{setupId,phase:'role_creating'});
      try {
        role=await fresh.roles.create({name:'Quarantined',permissions:[],mentionable:false,reason:`Spectrum Security quarantine setup ${setupId}`});
        if(!safeEmptyRole(fresh,role))throw new Error('Created quarantine role is not safe');
        await connection.execute('UPDATE guild_security SET quarantine_role_id=? WHERE guild_id=?',[role.id,guild.id]);
        await audit(connection,guild.id,actorId,'quarantine_setup_progress',{setupId,phase:'role_created',roleId:role.id});
      } catch(error) {await audit(connection,guild.id,actorId,'quarantine_setup_progress',{setupId,phase:'role_uncertain',error:safe(error)}).catch(()=>{});throw error;}
    }
    const permissions=infoOverwrites(fresh,me,role.id,actorId);
    if(!info) {
      await audit(connection,guild.id,actorId,'quarantine_setup_progress',{setupId,phase:'info_creating',roleId:role.id});
      try {
        info=await fresh.channels.create({name:'quarantine-info',type:ChannelType.GuildText,
          topic:'Your server access is restricted while the owner reviews a security case. Contact the server owner for assistance.',
          permissionOverwrites:permissions,reason:`Spectrum Security quarantine setup ${setupId}`});
        if(!sameGuild(info,guild.id)||info.type!==ChannelType.GuildText)throw new Error('Created quarantine channel is incompatible');
        await connection.execute('UPDATE guild_security SET quarantine_channel_id=? WHERE guild_id=?',[info.id,guild.id]);
        await audit(connection,guild.id,actorId,'quarantine_setup_progress',{setupId,phase:'info_created',roleId:role.id,channelId:info.id});
      } catch(error) {await audit(connection,guild.id,actorId,'quarantine_setup_progress',{setupId,phase:'info_uncertain',error:safe(error)}).catch(()=>{});throw error;}
    } else {
      await audit(connection,guild.id,actorId,'quarantine_info_planned',{setupId,channelId:info.id});
      await info.permissionOverwrites.set(permissions,`Spectrum Security quarantine setup ${setupId}`);
    }
    return {guild:fresh,setupId,config:{...settings,quarantine_role_id:role.id,quarantine_channel_id:info.id},roleId:role.id,channelId:info.id};
  },services,10);
  const counts={protected:0,already:0,skipped:0},errors=[];
  const channels=await initialized.guild.channels.fetch();
  for(const channel of list(channels).filter(patchable)) {
    try {
      const outcome=await run(guild.id,db,async connection=>{
        await owner(guild,actorId);
        const current=await config(connection,guild.id);
        if(current?.quarantine_role_id!==initialized.roleId||current?.quarantine_channel_id!==initialized.channelId)
          throw new Error('Quarantine configuration changed; stale setup will not edit its former role');
        return protectQuarantineChannel(channel,initialized.config,{db:connection,services});
      },services,10);
      counts[outcome]=(counts[outcome]||0)+1;
    } catch(error) {errors.push(`${channel.id}: ${safe(error)}`);}
  }
  return run(guild.id,db,async connection=>{
    const fresh=await owner(guild,actorId),current=await config(connection,guild.id),roles=await fresh.roles.fetch();
    const me=await fresh.members.fetchMe({force:true});
    const role=roles.get(initialized.roleId),all=await fresh.channels.fetch();
    if(current?.quarantine_role_id!==initialized.roleId||current?.quarantine_channel_id!==initialized.channelId||!safeEmptyRole(fresh,role))
      errors.push('Quarantine configuration changed during setup');
    for(const channel of list(all).filter(patchable))if(channel.id!==initialized.channelId&&!qDenied(channel,initialized.roleId))
      errors.push(`${channel.id}: isolation overwrite is absent or changed`);
    const info=all.get(initialized.channelId),everyone=info?.permissionsFor(fresh.roles.everyone);
    if(!info||!everyone||everyone.has(P.ViewChannel))errors.push('Quarantine information channel privacy could not be verified');
    const infoTag=info?.permissionOverwrites?.cache?.get(initialized.roleId),readMask=P.ViewChannel|P.ReadMessageHistory;
    if(!infoTag||bits(infoTag.allow)!==readMask||(bits(infoTag.deny)&(LOCK_MASK&~P.ViewChannel))!==(LOCK_MASK&~P.ViewChannel)||
        (bits(infoTag.deny)&P.ViewChannel)!==0n)errors.push('Quarantine information channel is not read-only for its tag');
    const allowedView=new Set([initialized.roleId,actorId,me.id]);
    for(const overwrite of list(info?.permissionOverwrites?.cache))
      if((bits(overwrite.allow)&P.ViewChannel)!==0n&&!allowedView.has(overwrite.id))errors.push('Quarantine information channel has an unrelated access grant');
    if(!me.permissions.has([P.ManageRoles,P.ManageChannels])||!info?.permissionsFor(me)?.has([P.ViewChannel,P.SendMessages]))
      errors.push('Bot permissions changed during quarantine setup');
    try {await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[initialized.roleId],{channels:all});}
    catch(error) {errors.push(safe(error));}
    const enabled=errors.length===0;
    if(current?.quarantine_role_id===initialized.roleId&&current?.quarantine_channel_id===initialized.channelId)
      await connection.execute('UPDATE guild_security SET quarantine_enabled=? WHERE guild_id=?',[enabled?1:0,guild.id]);
    invalidateGuild(guild.id);
    await audit(connection,guild.id,actorId,'quarantine_setup_progress',{setupId:initialized.setupId,phase:enabled?'complete':'degraded',
      roleId:initialized.roleId,channelId:initialized.channelId,counts,errors:errors.slice(0,100),at:now()});
    return {enabled,roleId:initialized.roleId,channelId:initialized.channelId,...counts,errors};
  },services,10);
}

async function roleCall(db,row,member,kind,roleId,callback,now) {
  if(row.journal.length>=1200)throw new Error('Quarantine journal budget reached; owner review required');
  const entry={id:randomUUID(),kind,roleId,status:'running',membershipMs:member.joinedTimestamp,at:now()};
  row.journal.push(entry);row.updated_ms=now();await writeCase(db,row);
  try {await callback();entry.status='applied';entry.completedAt=now();row.updated_ms=now();await writeCase(db,row);}
  catch(error) {entry.status='review';entry.error=safe(error);row.status='review';row.updated_ms=now();await writeCase(db,row).catch(()=>{});throw error;}
}
async function isolationProof(guild,member,settings,me) {
  const channels=await guild.channels.fetch(),errors=[];
  for(const channel of list(channels).filter(patchable)) {
    const permissions=channel.permissionsFor?.(member);
    if(!permissions) {errors.push(`${channel.id}: member permissions unavailable`);continue;}
    if(channel.id===settings.quarantine_channel_id) {
      if(!permissions.has(P.ViewChannel)||permissions.has(P.SendMessages)||permissions.has(P.Connect))errors.push(`${channel.id}: information channel permissions are not isolated`);
    } else if(permissions.has(P.ViewChannel)||permissions.has(P.SendMessages)||permissions.has(P.Connect))
      errors.push(`${channel.id}: retained role or member overwrite bypasses isolation`);
  }
  if(!channels.has(settings.quarantine_channel_id))errors.push('Quarantine information channel is missing');
  if(!me.permissions.has(P.ManageRoles))errors.push('Bot cannot manage quarantine roles');
  return errors;
}

export async function quarantineMember(guild,userId,{actorId=null,source='owner',caseId=null,db=null,services={}}={}) {
  const now=services.now||Date.now;
  return run(guild.id,db,async connection=>{
    const fresh=source==='owner'?await owner(guild,actorId):await guild.fetch();
    if(!fresh||fresh.id!==guild.id||!['owner','antinuke','rejoin','reconcile'].includes(source))throw new Error('Invalid quarantine authority or source');
    if(userId===fresh.ownerId||userId===fresh.client.user.id)throw new Error('Owner and bot identity cannot be quarantined');
    const settings=await config(connection,guild.id);
    if(!settings?.quarantine_enabled||!settings.quarantine_role_id)throw new Error('Quarantine is not fully configured');
    let row=await currentCase(connection,guild.id,userId);
    const previousRoleId=row?.role_id;
    let member;
    try {member=await fresh.members.fetch({user:userId,force:true});}
    catch(error) {
      if(error.code===10007&&row&&row.status!=='released') {
        row.updated_ms=now();await writeCase(connection,row);return {status:row.status,caseId:row.case_id,awaitingRejoin:true,errors:['Member is absent; quarantine remains active for rejoin']};
      }
      throw error;
    }
    const roles=await fresh.roles.fetch(),me=await fresh.members.fetchMe({force:true}),qRole=roles.get(settings.quarantine_role_id);
    const qIds=new Set([settings.quarantine_role_id,row?.role_id]);
    const removable=list(member.roles.cache).filter(role=>role.id!==guild.id&&!qIds.has(role.id)&&!role.managed)
      .sort((a,b)=>Number((bits(b.permissions)&~SAFE_VERIFIED_PERMISSIONS)!==0n)-Number((bits(a.permissions)&~SAFE_VERIFIED_PERMISSIONS)!==0n)||
        (b.position||0)-(a.position||0)||a.id.localeCompare(b.id));
    const stableSaved=row&&row.status!=='released';
    if(!stableSaved) {
      const id=caseId||randomUUID();if(!UUID.test(id))throw new Error('Invalid quarantine case identity');
      if(row)await audit(connection,guild.id,actorId,'quarantine_case_archived',{caseId:row.case_id,status:row.status,
        memberJoinedMs:row.member_joined_ms,savedRoles:row.saved_roles,journal:row.journal});
      row={guild_id:guild.id,user_id:userId,case_id:id,status:'applying',role_id:settings.quarantine_role_id,
        member_joined_ms:member.joinedTimestamp,saved_roles:removable.map(role=>({id:role.id,name:role.name,permissions:String(bits(role.permissions)),managed:false})),
        journal:[],source,created_ms:now(),updated_ms:now()};
    }
    if(!Number.isSafeInteger(member.joinedTimestamp))throw new Error('Current membership identity is unavailable');
    const errors=[],removed=[];
    const canManage=me.permissions.has(P.ManageRoles)&&below(member,me);
    let roleSafe=safeEmptyRole(fresh,qRole)&&![settings.unverified_role_id,settings.verified_role_id].includes(qRole?.id);
    if(roleSafe) {
      try {await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[qRole.id]);}
      catch(error) {roleSafe=false;errors.push(safe(error));}
    }
    if(!roleSafe)errors.push('Quarantine role is unavailable, privileged or has unsafe channel grants');
    if(!canManage)errors.push('Member hierarchy or bot permissions prevent role management');
    if(list(member.roles.cache).some(role=>role.managed&&(bits(role.permissions)&DANGEROUS_PERMISSIONS)!==0n))
      errors.push('Dangerous managed privileges cannot be removed');
    if(roleSafe&&canManage&&member.roles.cache.has(qRole.id)&&removable.length===0) {
      const proof=await isolationProof(fresh,member,settings,me);
      const outcome=errors.length||proof.length?'review':'active';
      if(row.status===outcome) {row.updated_ms=now();await writeCase(connection,row);return {status:outcome,caseId:row.case_id,removed:[],retained:[],errors:[...errors,...proof],unchanged:true};}
      errors.push(...proof);
    }
    if(row.status==='review'&&(!canManage||!roleSafe&&!member.roles.cache.has(settings.quarantine_role_id))) {
      row.updated_ms=now();await writeCase(connection,row);return {status:'review',caseId:row.case_id,removed:[],errors,unchanged:true};
    }
    row.status='applying';row.role_id=settings.quarantine_role_id;row.updated_ms=now();await writeCase(connection,row);
    await connection.execute('DELETE FROM captcha_sessions WHERE guild_id=? AND user_id=?',[guild.id,userId]);
    if(canManage&&!roleSafe&&member.roles.cache.has(settings.quarantine_role_id)&&qRole?.editable) {
      try {await roleCall(connection,row,member,'remove_unsafe_quarantine',settings.quarantine_role_id,
        ()=>member.roles.remove(settings.quarantine_role_id,`Spectrum Security quarantine safety ${row.case_id}`),now);}
      catch(error) {errors.push(safe(error));}
    }
    if(canManage&&roleSafe) {
      try {
        if(!member.roles.cache.has(qRole.id))await roleCall(connection,row,member,'add_quarantine',qRole.id,
          ()=>member.roles.add(qRole.id,`Spectrum Security quarantine ${row.case_id}`),now);
        const tag=await fresh.roles.fetch(qRole.id,{force:true});
        if(!safeEmptyRole(fresh,tag))throw new Error('Quarantine role changed after assignment');
        await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[tag.id]);
        for(const role of removable) {
          if(!role.editable) {errors.push(`${role.id}: role is not removable`);continue;}
          await roleCall(connection,row,member,'remove_access',role.id,
            ()=>member.roles.remove(role.id,`Spectrum Security quarantine ${row.case_id}`),now);removed.push(role.id);
        }
        // A stale previous quarantine tag may only reduce isolation. Remove it
        // after the current safe tag has been applied, never before.
        if(stableSaved&&previousRoleId!==settings.quarantine_role_id&&member.roles.cache.has(previousRoleId))
          await roleCall(connection,row,member,'remove_old_quarantine',previousRoleId,
            ()=>member.roles.remove(previousRoleId,`Spectrum Security quarantine ${row.case_id}`),now);
        const latestRoles=await fresh.roles.fetch(),latestQ=latestRoles.get(settings.quarantine_role_id);
        if(!safeEmptyRole(fresh,latestQ))throw new Error('Quarantine role became unsafe during containment');
        await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[latestQ.id]);
        member=await fresh.members.fetch({user:userId,force:true});
        if(!member.roles.cache.has(latestQ.id))errors.push('Quarantine tag could not be confirmed');
        if(list(member.roles.cache).some(role=>role.id!==guild.id&&role.id!==latestQ.id&&!role.managed))errors.push('Removable access roles remain');
        errors.push(...await isolationProof(fresh,member,settings,me));
      } catch(error) {
        errors.push(safe(error));
        // If an administrator changed the tag to carry powers, remove our own
        // unsafe grant immediately when hierarchy permits; never claim isolation.
        try {
          const tag=await fresh.roles.fetch(settings.quarantine_role_id,{force:true});
          member=await fresh.members.fetch({user:userId,force:true});
          let unsafe=!safeEmptyRole(fresh,tag);
          if(!unsafe)try {await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[tag.id]);}catch {unsafe=true;}
          if(tag&&unsafe&&tag.editable&&member.roles.cache.has(tag.id))
            await roleCall(connection,row,member,'remove_unsafe_quarantine',tag.id,
              ()=>member.roles.remove(tag.id,`Spectrum Security quarantine safety ${row.case_id}`),now);
        } catch(cleanup) {errors.push(safe(cleanup));}
      }
    }
    row.status=errors.length?'review':'active';row.updated_ms=now();await writeCase(connection,row);
    await audit(connection,guild.id,actorId,'member_quarantined',{userId,caseId:row.case_id,status:row.status,source,removed,errors:errors.slice(0,50)});
    await notifyCase(fresh,userId,row.case_id,row.status,services);
    return {status:row.status,caseId:row.case_id,removed,retained:list(member.roles.cache).filter(role=>role.managed).map(role=>role.id),errors};
  },services);
}

export async function releaseQuarantine(guild,userId,{actorId,restoreRoles=false,db=null,services={}}={}) {
  const now=services.now||Date.now;
  return run(guild.id,db,async connection=>{
    const fresh=await owner(guild,actorId),settings=await config(connection,guild.id),row=await currentCase(connection,guild.id,userId);
    if(!row||row.status==='released')return {status:'released',restored:[],skipped:[],message:'No active quarantine case'};
    const member=await fresh.members.fetch({user:userId,force:true}),roles=await fresh.roles.fetch(),me=await fresh.members.fetchMe({force:true});
    const qIds=[...new Set([row.role_id,settings?.quarantine_role_id].filter(Boolean))];
    if(!me.permissions.has(P.ManageRoles)||!below(member,me))throw new Error('Member hierarchy or bot permissions prevent release');
    if(restoreRoles&&member.joinedTimestamp!==row.member_joined_ms)throw new Error('Membership changed; saved roles cannot be restored');
    const unverified=settings?.enabled?roles.get(settings.unverified_role_id):null;
    if(settings?.enabled&&(!safeEmptyRole(fresh,unverified)||qIds.includes(unverified.id)))throw new Error('Safe Unverified role is required before release');
    const candidates=[],skipped=[];
    if(restoreRoles)for(const saved of row.saved_roles) {
      const role=roles.get(saved.id);
      if(saved.id===guild.id||qIds.includes(saved.id)||!role||(services.isSafeVerifiedRole||isSafeVerifiedRole)(role)!==true||
          String(bits(role.permissions))!==saved.permissions) {skipped.push({roleId:saved.id,reason:'Missing, privileged, managed, uneditable, or changed role'});continue;}
      try {await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[role.id]);candidates.push(role);}
      catch(error) {skipped.push({roleId:role.id,reason:safe(error)});}
    }
    // Each role is journaled separately and revalidated before completing release.
    row.status='applying';row.updated_ms=now();await writeCase(connection,row);
    await connection.execute('DELETE FROM captcha_sessions WHERE guild_id=? AND user_id=?',[guild.id,userId]);
    const restored=[],attemptedRestores=[];let addedUnverified=false;
    try {
      if(unverified&&!member.roles.cache.has(unverified.id)) {
        await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[unverified.id]);
        addedUnverified=true;
        await roleCall(connection,row,member,'add_unverified',unverified.id,()=>member.roles.add(unverified.id,`Spectrum Security quarantine release ${row.case_id}`),now);
      }
      for(const role of candidates)if(!member.roles.cache.has(role.id)) {
        attemptedRestores.push(role.id);
        await roleCall(connection,row,member,'restore_ordinary',role.id,()=>member.roles.add(role.id,`Spectrum Security owner-reviewed quarantine release ${row.case_id}`),now);restored.push(role.id);
      }
      const liveRoles=await fresh.roles.fetch();
      if(unverified&&!safeEmptyRole(fresh,liveRoles.get(unverified.id)))throw new Error('Unverified role changed during release');
      for(const roleId of restored) {
        const live=liveRoles.get(roleId),saved=row.saved_roles.find(role=>role.id===roleId);
        if(!live||(services.isSafeVerifiedRole||isSafeVerifiedRole)(live)!==true||String(bits(live.permissions))!==saved.permissions)
          throw new Error('Restored ordinary role changed during release');
      }
      await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[...restored,...(unverified?[unverified.id]:[])]);
      for(const roleId of qIds)if(member.roles.cache.has(roleId))await roleCall(connection,row,member,'remove_quarantine',roleId,
        ()=>member.roles.remove(roleId,`Spectrum Security quarantine release ${row.case_id}`),now);
      const latest=await fresh.members.fetch({user:userId,force:true});
      if(latest.joinedTimestamp!==member.joinedTimestamp||qIds.some(roleId=>latest.roles.cache.has(roleId))||
          unverified&&!latest.roles.cache.has(unverified.id))throw new Error('Release state could not be confirmed');
      row.status='released';row.updated_ms=now();await writeCase(connection,row);
      await audit(connection,guild.id,actorId,'quarantine_released',{userId,caseId:row.case_id,restoreRoles,restored,skipped});
      await notifyCase(fresh,userId,row.case_id,'released',services);
      return {status:'released',restored,skipped,message:unverified?'Released to Unverified; old challenges were invalidated.':'Quarantine released; old challenges were invalidated.'};
    } catch(error) {
      // A failed optional grant must not leave newly-added ordinary access roles
      // bypassing the retained quarantine deny. Do not restore powers here.
      for(const roleId of attemptedRestores)try {await roleCall(connection,row,member,'rollback_ordinary',roleId,
        ()=>member.roles.remove(roleId,`Spectrum Security quarantine release rollback ${row.case_id}`),now);}catch {
        // The original grant intent was persisted before its API call. If the
        // database is unavailable during compensation, remove only that own
        // attempted access grant; do not retain a privilege bypass for logging.
        try {await member.roles.remove(roleId,`Spectrum Security quarantine release safety rollback ${row.case_id}`);}catch { /* Owner review remains required. */ }
      }
      try {
        const current=await fresh.members.fetch({user:userId,force:true}),tag=await fresh.roles.fetch(settings.quarantine_role_id,{force:true});
        if(safeEmptyRole(fresh,tag)) {
          await (services.assertSafeChannelRoleOverwrites||assertSafeChannelRoleOverwrites)(fresh,[tag.id]);
          if(!current.roles.cache.has(tag.id))await roleCall(connection,row,current,'restore_quarantine',tag.id,
            ()=>current.roles.add(tag.id,`Spectrum Security quarantine release rollback ${row.case_id}`),now);
        }
        if(addedUnverified) {
          const latestU=await fresh.roles.fetch(unverified.id,{force:true});
          if(!safeEmptyRole(fresh,latestU))await roleCall(connection,row,current,'remove_unsafe_unverified',unverified.id,
            ()=>current.roles.remove(unverified.id,`Spectrum Security quarantine release safety ${row.case_id}`),now);
        }
      } catch { /* Persistent review blocks verification; owner intervention is required. */ }
      row.status='review';row.updated_ms=now();await writeCase(connection,row).catch(()=>{});
      throw new Error(`Quarantine release needs review: ${safe(error)}`);
    }
  },services);
}

export async function reconcileQuarantines(client,{limit=10,services={}}={}) {
  if(!Number.isSafeInteger(limit)||limit<1||limit>25)throw new Error('Quarantine reconciliation limit must be 1–25');
  const pool=(services.getPool||getPool)();
  const [rows]=await pool.execute(`SELECT q.guild_id,q.user_id FROM quarantined_members q
    JOIN guild_security g ON g.guild_id=q.guild_id WHERE q.status<>'released' AND g.quarantine_enabled=1
    ORDER BY q.updated_ms ASC LIMIT ?`,[limit]);
  const outcomes=[];
  for(const row of rows) {
    try {
      const guild=await client.guilds.fetch(row.guild_id);
      outcomes.push(await quarantineMember(guild,row.user_id,{source:'reconcile',services}));
    } catch(error) {
      // Fairly rotate unavailable guilds instead of starving every later case.
      await pool.execute('UPDATE quarantined_members SET status=\'review\',updated_ms=? WHERE guild_id=? AND user_id=?',
        [(services.now||Date.now)(),row.guild_id,row.user_id]).catch(()=>{});
      outcomes.push({guildId:row.guild_id,userId:row.user_id,status:'review',errors:[safe(error)]});
    }
  }
  return outcomes;
}
