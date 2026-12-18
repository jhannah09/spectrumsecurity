import { getPool, transaction } from '../db.js';
import {PermissionFlagsBits} from 'discord.js';
import { log } from '../logger.js';
import { sanitizeText } from '../logger.js';
import {ensureDefense} from '../defense-store.js';
import {getManagedLogChannels,managedLogPrivate} from './auto-channels.js';
import {
  validAlertCategory,routeTargets,joinBatchMessage,
  MAX_ALERT_ROUTES_PER_GUILD,MAX_ALERT_ROUTES_PER_CATEGORY
} from './routing.js';

const routesCache=new Map();
const notificationCooldowns=new Map();
const ROUTE_CACHE_MS=10_000;
const JOIN_BATCH_MS=15_000;
const joinBatches=new Map();
const joinSeen=new Map();
const MAX_ACTIVE_JOIN_BATCHES=1000;
const queues=new Map();
let pendingAlerts=0;
let activeDeliveries=0;
const MAX_PENDING_ALERTS=200,MAX_GUILD_PENDING=20,MAX_DELIVERIES=4;
let stopped=false;

function drainAlerts() {
  while(activeDeliveries<MAX_DELIVERIES) {
    const selected=[...queues.entries()].find(([,state])=>!state.running&&state.items.length);
    if(!selected) return;
    const [guildId,state]=selected,job=state.items.shift();
    pendingAlerts--;state.running=true;activeDeliveries++;
    void deliverSecurityAlert(...job).catch(error=>log('warn','alert_delivery_failed',{guildId,error:error.message})).finally(()=>{
      activeDeliveries--;state.running=false;
      if(!state.items.length) queues.delete(guildId);
      drainAlerts();
    });
  }
}

// Delivery is deliberately separate from containment. Bounded notification work
// cannot keep a security guild lock waiting for a Discord message rate limit.
export async function sendSecurityAlert(guild,category,content,options={},services={}) {
  if(!validAlertCategory(category)||category==='all') throw new TypeError('Alert must have a concrete category');
  const state=queues.get(guild.id)||{items:[],running:false};
  if(stopped||pendingAlerts>=MAX_PENDING_ALERTS||state.items.length>=MAX_GUILD_PENDING) {
    log('warn','alert_queue_saturated',{guildId:guild.id,category});
    return {queued:false,dropped:true};
  }
  state.items.push([guild,category,sanitizeText(String(content)).slice(0,1900),options,services]);
  queues.set(guild.id,state);pendingAlerts++;drainAlerts();
  return {queued:true};
}

function invalidateRoutes(guildId) { routesCache.delete(guildId); }
export async function listAlertRoutes(guildId,{refresh=false}={}) {
  const cached=routesCache.get(guildId);
  if(!refresh && cached && cached.expires>Date.now()) return cached.rows;
  const [rows]=await getPool().execute(
    'SELECT category,channel_id FROM guild_alert_channels WHERE guild_id=? ORDER BY category,channel_id',
    [guildId]
  );
  if(routesCache.size>=4000) routesCache.clear();
  routesCache.set(guildId,{rows,expires:Date.now()+ROUTE_CACHE_MS});
  return rows;
}
export async function addAlertRoute(guildId,category,channelId) {
  if(!validAlertCategory(category)) throw new TypeError('Invalid category');
  const result=await transaction(async db=>{
    // Serialize updates for this guild to enforce route limits under concurrent command requests.
    await ensureDefense(guildId,db);
    const [[guild]]=await db.execute('SELECT guild_id FROM defense_guilds WHERE guild_id=? FOR UPDATE',[guildId]);
    if(!guild) throw new Error('Alert route server initialization could not be confirmed');
    const [[existing]]=await db.execute(
      'SELECT COUNT(*) AS total, SUM(category=?) AS in_category FROM guild_alert_channels WHERE guild_id=?',
      [category,guildId]
    );
    const [[duplicate]]=await db.execute(
      'SELECT channel_id FROM guild_alert_channels WHERE guild_id=? AND category=? AND channel_id=?',
      [guildId,category,channelId]
    );
    if(duplicate) return 'exists';
    if(Number(existing.total)>=MAX_ALERT_ROUTES_PER_GUILD) return 'guild_limit';
    if(Number(existing.in_category)>=MAX_ALERT_ROUTES_PER_CATEGORY) return 'category_limit';
    await db.execute(
      'INSERT INTO guild_alert_channels (guild_id,category,channel_id) VALUES (?,?,?)',
      [guildId,category,channelId]
    );
    return 'added';
  });
  invalidateRoutes(guildId);
  return result;
}
export async function removeAlertRoute(guildId,category,channelId) {
  if(!validAlertCategory(category)) throw new TypeError('Invalid category');
  const [result]=await getPool().execute(
    'DELETE FROM guild_alert_channels WHERE guild_id=? AND category=? AND channel_id=?',
    [guildId,category,channelId]
  );
  invalidateRoutes(guildId);
  return result.affectedRows>0;
}
export async function clearAlertRoutes(guildId) {
  const [result]=await getPool().execute('DELETE FROM guild_alert_channels WHERE guild_id=?',[guildId]);
  invalidateRoutes(guildId);
  return result.affectedRows;
}

/** Best-effort Discord notifications; the originating security event remains independently audited. */
export async function deliverSecurityAlert(guild,category,content,{throttleKey=null,throttleMs=0,fallbackChannelId=null}={},services={}) {
  if(!validAlertCategory(category)||category==='all') throw new TypeError('Alert must have a concrete category');
  const routes=await (services.listAlertRoutes || listAlertRoutes)(guild.id);
  const targets=routeTargets(routes,category);
  if(!targets.length && fallbackChannelId) targets.push(fallbackChannelId);
  if(!targets.length) return {attempted:0,sent:0,failed:0};
  const managed=new Set((await (services.getManagedLogChannels||getManagedLogChannels)(guild.id)).map(row=>row.channel_id));
  if(targets.some(id=>managed.has(id))) {
    const fresh=await guild.fetch();
    if(!fresh||fresh.id!==guild.id)throw new Error('Fresh managed-log server identity is unavailable');
    guild=fresh;
    await guild.roles.fetch();
  }
  if(throttleKey && throttleMs>0) {
    const key=`${guild.id}:${category}:${throttleKey}`;
    const now=Date.now();
    if((notificationCooldowns.get(key)||0)>now) return {attempted:0,sent:0,failed:0,throttled:true};
    if(notificationCooldowns.size>=5000) {
      for(const [k,expiry] of notificationCooldowns) if(expiry<=now) notificationCooldowns.delete(k);
      if(notificationCooldowns.size>=5000) notificationCooldowns.clear();
    }
    notificationCooldowns.set(key,now+throttleMs);
  }
  const me=await guild.members.fetchMe({force:true});
  const message={content:sanitizeText(String(content)).slice(0,1900),allowedMentions:{parse:[],repliedUser:false}};
  const results=[];
  for(const channelId of targets) results.push(await Promise.resolve().then(async()=>{
    const channel=await guild.channels.fetch(channelId,{force:true});
    if(!channel?.send||channel.guildId!==guild.id) throw new Error('Alert channel missing or incompatible');
    const publicView=channel.permissionsFor(guild.roles.everyone);
    if(!publicView || publicView.has(PermissionFlagsBits.ViewChannel))
      throw new Error('Alert delivery blocked: destination privacy could not be verified');
    if(managed.has(channelId)&&!managedLogPrivate(channel,guild))
      throw new Error('Alert delivery blocked: managed log permissions changed; owner review required');
    if(!channel.permissionsFor(me)?.has([PermissionFlagsBits.ViewChannel,PermissionFlagsBits.SendMessages]))
      throw new Error('Alert delivery blocked: bot cannot view and send');
    if(channel.permissionsFor(me)?.has(PermissionFlagsBits.EmbedLinks)){
      await channel.send({allowedMentions:message.allowedMentions,embeds:[{
        title:'Spectrum Security · '+category,description:message.content,
        color:category==='antinuke'?0xff9da8:category==='verification'?0xffb476:0xe1c1ff,
        timestamp:new Date().toISOString(),footer:{text:'Server '+guild.id}
      }]});
    } else await channel.send(message);
  }).then(value=>({status:'fulfilled',value}),reason=>({status:'rejected',reason})));
  let sent=0,failed=0;
  for(let i=0;i<results.length;i++) {
    if(results[i].status==='fulfilled') sent++;
    else {
      failed++;
      log('warn','alert_delivery_failed',{guildId:guild.id,channelId:targets[i],category,
        error:results[i].reason?.message||'Discord API error'});
    }
  }
  return {attempted:targets.length,sent,failed};
}

/** Aggregate joins per guild, avoiding channel-message floods during a raid. */
export async function queueJoinAlert(member,conf={},services={}) {
  const guild=member.guild;
  const memberId=member.id,joined=member.joinedTimestamp,created=member.user?.createdTimestamp;
  const now=(services.now||Date.now)();
  if(!guild?.id||!/^\d{16,22}$/.test(memberId||'')||!Number.isSafeInteger(joined)||
      joined<1||joined<now-120_000||joined>now+30_000)return;
  const routes=await (services.listAlertRoutes||listAlertRoutes)(guild.id);
  if(!routeTargets(routes,'join').length) return;
  for(const [key,until] of joinSeen)if(until<=now)joinSeen.delete(key);
  const membershipKey=`${guild.id}:${memberId}:${joined}`;
  if(joinSeen.has(membershipKey))return;
  if(joinSeen.size>=10_000){log('warn','join_log_capacity',{guildId:guild.id});return;}
  joinSeen.set(membershipKey,now+120_000);
  let state=joinBatches.get(guild.id);
  if(!state) {
    if(joinBatches.size>=MAX_ACTIVE_JOIN_BATCHES) return;
    state={guild,count:0,youngCount:0,lastId:null,timer:null};
    joinBatches.set(guild.id,state);
    state.timer=(services.setTimeout||setTimeout)(()=>{
      joinBatches.delete(guild.id);
      const content=joinBatchMessage({...state,windowSeconds:JOIN_BATCH_MS/1000});
      void (services.sendSecurityAlert||sendSecurityAlert)(state.guild,'join',content).catch(error=>
        log('warn','join_alert_failed',{guildId:guild.id,error:error.message}));
    },JOIN_BATCH_MS);
    state.timer.unref?.();
  }
  state.count++;
  if(Number.isFinite(created)&&created<=now&&now-created<Number(conf.raid_young_age_days??3)*86_400_000)state.youngCount++;
  state.lastId=memberId;
}

export function stopAlertBatches() {
  stopped=true;
  for(const state of queues.values()) state.items=[];
  pendingAlerts=0;
  for(const state of joinBatches.values()) clearTimeout(state.timer);
  joinBatches.clear();
  joinSeen.clear();
  routesCache.clear();
  notificationCooldowns.clear();
}
export function pruneAlertState(now=Date.now()) {
  for(const [key,until] of joinSeen)if(until<=now)joinSeen.delete(key);
  for(const [key,value] of routesCache) if(value.expires<=now) routesCache.delete(key);
  for(const [key,until] of notificationCooldowns) if(until<=now) notificationCooldowns.delete(key);
}
export const alertQueueState=()=>({pending:pendingAlerts,active:activeDeliveries,guilds:queues.size});
