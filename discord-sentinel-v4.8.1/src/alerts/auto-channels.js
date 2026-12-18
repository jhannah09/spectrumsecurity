import {randomUUID} from 'node:crypto';
import {ChannelType,PermissionFlagsBits as P,OverwriteType} from 'discord.js';
import {getPool as defaultPool} from '../db.js';
import {withGuildLock as defaultLock,createGuildLock} from '../defense-lock.js';
import {addAlertRoute,listAlertRoutes} from './dispatcher.js';
import {MAX_ALERT_ROUTES_PER_GUILD} from './routing.js';
import {log as defaultLog,sanitizeText} from '../logger.js';
import {redactSecrets} from '../core/secrets.js';

export const DEFAULT_LOG_CHANNELS=Object.freeze([
  {category:'raid',name:'spectrum-raid-logs',topic:'Raid detection, invite pause and lockdown events'},
  {category:'join',name:'spectrum-join-logs',topic:'Batched new-member joins and join gate failures'},
  {category:'verification',name:'spectrum-verification-logs',topic:'Verification successes and failures'},
  {category:'spam',name:'spectrum-spam-logs',topic:'Spam scoring, message cleanup and moderation events'},
  {category:'antinuke',name:'spectrum-antinuke-logs',topic:'Attributed anti-nuke incidents and containment'},
  {category:'moderation',name:'spectrum-moderation-logs',topic:'Member moderation and security actions'},
  {category:'ban',name:'spectrum-ban-logs',topic:'Confirmed server member bans'},
  {category:'quarantine',name:'spectrum-quarantine-logs',topic:'Quarantine applications, releases and review outcomes'},
  {category:'unban',name:'spectrum-unban-logs',topic:'Server ban removals'},
  {category:'detection',name:'spectrum-detection-logs',topic:'Threat detections, uncertain attribution and degraded coverage'}
]);
const ID=/^[1-9]\d{15,21}$/,UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const validId=value=>typeof value==='string'&&ID.test(value);
const ongoing=new Map();
const safe=(error,secrets=[])=>sanitizeText(String(redactSecrets(String(error?.message||error),secrets))).slice(0,300);
function oncePerGuild(guildId,fn) {
  const previous=ongoing.get(guildId)||Promise.resolve(),next=previous.catch(()=>{}).then(fn);
  ongoing.set(guildId,next);
  return next.finally(()=>{if(ongoing.get(guildId)===next)ongoing.delete(guildId);});
}
const bit=value=>BigInt(value?.bitfield??value??0);
/** Owner/Spectrum Security-only initial visibility. Extra role/member View Channel grants
 * require review rather than silent adoption by a privileged deployment. */
export function privateManagedLog(channel,guild,botId,{parent=false}={}) {
  if(!channel||(channel.guildId??channel.guild?.id)!==guild.id||channel.type!==(parent?ChannelType.GuildCategory:ChannelType.GuildText))return false;
  const everyone=channel.permissionsFor?.(guild.roles.everyone);
  if(!everyone||everyone.has(P.ViewChannel))return false;
  const overwrites=channel.permissionOverwrites?.cache;
  if(!overwrites||typeof overwrites.values!=='function')return false;
  let deny=false;
  try {
    for(const overwrite of overwrites.values()) {
      const allow=bit(overwrite.allow),denied=bit(overwrite.deny);
      if(overwrite.id===guild.id) {
        deny=(denied&P.ViewChannel)!==0n;
        if((allow&P.ViewChannel)!==0n)return false;
      } else if((allow&P.ViewChannel)!==0n&&overwrite.id!==botId&&overwrite.id!==guild.ownerId)return false;
    }
  } catch {return false;}
  return deny;
}
export function managedLogPrivate(channel,guild,ownerId=guild?.ownerId,botId=guild?.client?.user?.id) {
  return ownerId===guild?.ownerId&&privateManagedLog(channel,guild,botId);
}
export async function getManagedLogChannels(guildId,services={}) {
  const [rows]=await (services.getPool||defaultPool)().execute(`SELECT category,channel_id,parent_id
    FROM guild_log_channels WHERE guild_id=? ORDER BY category`,[guildId]);
  return rows;
}

/** Persisted IDs and pre-create intents own resources; names never do. A
 * running/review creation is never replayed because the Discord outcome may be
 * unknown. Network work stays outside the urgent per-guild security lock. */
export async function autoCreateLogChannels(guild,requestedBy,services={}) {
  if(!validId(guild?.id||'')||!validId(requestedBy||''))throw new Error('Invalid log setup server or owner identity');
  const getPool=services.getPool||defaultPool,lock=services.withGuildLock||(services.getPool?createGuildLock({getPool}):defaultLock),
    routesFor=services.listAlertRoutes||listAlertRoutes,route=services.addAlertRoute||addAlertRoute,
    now=services.now||Date.now,log=services.log||defaultLog;
  const clean=error=>safe(error,typeof guild.client?.token==='string'?[guild.client.token]:[]);
  return oncePerGuild(guild.id,async()=>{
    let fresh,me;
    async function identity() {
      fresh=await guild.fetch();
      if(!fresh||fresh.id!==guild.id||fresh.ownerId!==requestedBy||!validId(fresh.client?.user?.id||''))throw new Error('Only the fresh current server owner can authorize private log setup');
      await fresh.roles.fetch();me=await fresh.members.fetchMe({force:true});
      if(me?.id!==fresh.client.user.id||me.guild?.id!==fresh.id||!me.permissions?.has(P.ManageChannels))
        throw new Error('Spectrum Security needs Manage Channels and a confirmed current membership to create private log channels');
    }
    await identity();
    const saved=await getManagedLogChannels(guild.id,{getPool}),routes=await routesFor(guild.id,{refresh:true});
    const needed=DEFAULT_LOG_CHANNELS.filter(item=>{
      const row=saved.find(entry=>entry.category===item.category);
      return !row||!routes.some(entry=>entry.category===item.category&&entry.channel_id===row.channel_id);
    });
    if(routes.length+needed.length>MAX_ALERT_ROUTES_PER_GUILD)throw new Error(`Not enough alert-route slots (${routes.length}/${MAX_ALERT_ROUTES_PER_GUILD}); remove unused routes before log setup`);
    const outcome={created:[],reused:[],errors:[],categoryId:null};
    const writes=[{id:guild.id,type:OverwriteType.Role,deny:[P.ViewChannel]},
      {id:me.id,type:OverwriteType.Member,allow:[P.ViewChannel,P.SendMessages,P.ReadMessageHistory]},
      {id:requestedBy,type:OverwriteType.Member,allow:[P.ViewChannel,P.ReadMessageHistory]}];
    const journal=(db,type,details)=>db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
      [guild.id,requestedBy,type,JSON.stringify(details)]);
    async function existing(id) {
      if(!validId(id||''))return null;
      try {return await fresh.channels.fetch(id,{force:true});}
      catch(error){if(Number(error?.code)===10003)return null;throw error;}
    }
    async function prepare(category,parentId,known=null) {
      return lock(guild.id,async db=>{
        const [[old]]=await db.execute('SELECT * FROM guild_log_channel_plans WHERE guild_id=? AND category=?',[guild.id,category]);
        if(old)return old;
        const at=now(),id=randomUUID(),status=known?'applied':'planned';
        await db.beginTransaction();
        try {
          await db.execute(`INSERT INTO guild_log_channel_plans
            (guild_id,category,id,owner_id,status,channel_id,parent_id,created_ms,updated_ms)
            VALUES (?,?,?,?,?,?,?,?,?)`,[guild.id,category,id,requestedBy,status,known?.id||null,parentId,at,at]);
          await journal(db,known?'log_channel_adopted':'log_channel_planned',{planId:id,category,channelId:known?.id||null,parentId});
          await db.commit();
        } catch(error){await db.rollback();throw error;}
        return {guild_id:guild.id,category,id,owner_id:requestedBy,status,channel_id:known?.id||null,parent_id:parentId,created_ms:at,updated_ms:at};
      },{priority:20});
    }
    async function materialize(category,parentId,known=null) {
      await identity();
      const parent=category==='__parent',definition=DEFAULT_LOG_CHANNELS.find(item=>item.category===category);
      const plan=await prepare(category,parentId,known);
      if(plan.guild_id!==guild.id||plan.category!==category||plan.owner_id!==requestedBy||!UUID.test(plan.id||''))throw new Error('Managed log creation plan needs owner review');
      if(plan.status==='applied') {
        const channel=await existing(plan.channel_id);
        if(!privateManagedLog(channel,fresh,me.id,{parent}))throw new Error('Managed log channel is missing or its private permissions changed; owner review required');
        if(!parent&&!channel.permissionsFor(me)?.has([P.ViewChannel,P.SendMessages]))throw new Error('Spectrum Security cannot post to the existing managed log channel');
        return {channel,created:false};
      }
      if(plan.status!=='planned')throw new Error(`Managed log creation is ${plan.status}; inspect its outcome before retrying`);
      await identity();
      let claimed=false;
      await lock(guild.id,async db=>{
        const [result]=await db.execute("UPDATE guild_log_channel_plans SET status='running',updated_ms=? WHERE guild_id=? AND category=? AND id=? AND owner_id=? AND status='planned'",
          [now(),guild.id,category,plan.id,requestedBy]);claimed=result.affectedRows===1;
      },{priority:20});
      if(!claimed)throw new Error('Managed log plan could not be claimed; no channel created');
      let channel;
      try {
        channel=await fresh.channels.create({name:parent?'SPECTRUM SECURITY LOGS':definition.name,
          type:parent?ChannelType.GuildCategory:ChannelType.GuildText,
          ...(parent?{}:{parent:parentId,topic:definition.topic}),permissionOverwrites:writes,
          reason:`Spectrum Security log setup ${plan.id} ${category}`});
        if(!privateManagedLog(channel,fresh,me.id,{parent})||!parent&&!channel.permissionsFor(me)?.has([P.ViewChannel,P.SendMessages]))
          throw new Error('Created log channel failed its private permission check');
        await lock(guild.id,async db=>{
          await db.beginTransaction();
          try {
            const [changed]=await db.execute("UPDATE guild_log_channel_plans SET status='applied',channel_id=?,parent_id=?,last_error=NULL,updated_ms=? WHERE guild_id=? AND category=? AND id=? AND status='running'",
              [channel.id,parentId,now(),guild.id,category,plan.id]);
            if(changed.affectedRows!==1)throw new Error('Managed log receipt could not be committed');
            if(!parent)await db.execute(`INSERT INTO guild_log_channels (guild_id,category,channel_id,parent_id)
              VALUES (?,?,?,?) ON DUPLICATE KEY UPDATE channel_id=VALUES(channel_id),parent_id=VALUES(parent_id)`,[guild.id,category,channel.id,parentId]);
            await journal(db,'log_channel_created',{planId:plan.id,category,channelId:channel.id,parentId});
            await db.commit();
          } catch(error){await db.rollback();throw error;}
        },{priority:20});
        return {channel,created:true};
      } catch(error) {
        // A failed request can have created its channel. Retain the intent and
        // optional returned ID; never delete or recreate by guessing its name.
        try {await getPool().execute("UPDATE guild_log_channel_plans SET status='review',channel_id=COALESCE(?,channel_id),last_error=?,updated_ms=? WHERE guild_id=? AND category=? AND id=? AND status='running'",
          [channel?.id||null,clean(error),now(),guild.id,category,plan.id]);}catch { /* Durable running still blocks replay. */ }
        throw error;
      }
    }
    let parent;
    try {
      let known=null;
      for(const row of saved) {
        const candidate=await existing(row.parent_id);
        if(privateManagedLog(candidate,fresh,me.id,{parent:true})){known=candidate;break;}
      }
      parent=(await materialize('__parent',null,known)).channel;outcome.categoryId=parent.id;
    } catch(error) {outcome.errors.push(`category: ${clean(error)}`);return outcome;}
    for(const {category} of DEFAULT_LOG_CHANNELS) {
      try {
        const previous=saved.find(row=>row.category===category),known=previous?await existing(previous.channel_id):null;
        if(previous&&!privateManagedLog(known,fresh,me.id))throw new Error('Existing managed log is missing or not private; owner review required');
        const {channel,created}=await materialize(category,parent.id,known);
        const routed=await route(guild.id,category,channel.id);
        if(!['added','exists'].includes(routed))throw new Error(`Alert route setup failed: ${routed}`);
        (created?outcome.created:outcome.reused).push(channel.id);
      } catch(error) {
        outcome.errors.push(`${category}: ${clean(error)}`);
        log('warn','auto_log_channel_failed',{guildId:guild.id,category,error:clean(error)});
      }
    }
    await getPool().execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
      [guild.id,requestedBy,'auto_logs_setup',JSON.stringify({created:outcome.created.length,reused:outcome.reused.length,errors:outcome.errors})]).catch(()=>{});
    return outcome;
  });
}
