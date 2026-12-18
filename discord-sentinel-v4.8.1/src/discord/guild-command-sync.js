import {Routes} from 'discord.js';
import {getCommandPayloads} from './command-registry.js';
import {log as defaultLog} from '../logger.js';
import {redactSecrets} from '../core/secrets.js';

const ID=/^[1-9]\d{15,21}$/;
const validId=value=>typeof value==='string'&&ID.test(value);
function localization(value) {
  if(value===undefined||value===null)return null;
  if(typeof value!=='object'||Array.isArray(value))throw new Error('Invalid command localization');
  const entries=Object.entries(value).filter(([,text])=>text!==null&&text!==undefined).sort(([a],[b])=>a.localeCompare(b));
  return entries.length?Object.fromEntries(entries):null;
}
function named(value) {
  return {name:value.name,name_localizations:localization(value.name_localizations)};
}
function option(value,depth=0) {
  if(!value||typeof value!=='object'||Array.isArray(value)||depth>3)throw new Error('Invalid command option');
  const options=value.options??[],choices=value.choices??[],channelTypes=value.channel_types??[];
  if(!Array.isArray(options)||options.length>25||!Array.isArray(choices)||choices.length>25||
      !Array.isArray(channelTypes)||channelTypes.length>32)throw new Error('Invalid command option bounds');
  return {...named(value),type:value.type,description:value.description??'',
    description_localizations:localization(value.description_localizations),required:value.required===true,
    autocomplete:value.autocomplete===true,options:options.map(row=>option(row,depth+1)),
    choices:choices.map(row=>({...named(row),value:row.value})),channel_types:[...channelTypes].sort((a,b)=>a-b),
    min_value:value.min_value??null,max_value:value.max_value??null,
    min_length:value.min_length??null,max_length:value.max_length??null};
}
/** Ignore Discord's generated IDs/version fields, while comparing the command
 * names, options, descriptions and permission defaults that this bot owns. */
export function normalizeCommandDefinitions(commands) {
  if(!Array.isArray(commands)||commands.length>100)throw new Error('Invalid command collection');
  return commands.map(value=>{
    if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Invalid command definition');
    const options=value.options??[];
    if(!Array.isArray(options)||options.length>25)throw new Error('Invalid command option count');
    return {...named(value),type:value.type??1,description:value.description??'',
      description_localizations:localization(value.description_localizations),
      default_member_permissions:value.default_member_permissions==null?null:String(value.default_member_permissions),
      nsfw:value.nsfw===true,options:options.map(row=>option(row))};
  }).sort((a,b)=>a.type-b.type||a.name.localeCompare(b.name));
}
const same=(a,b)=>JSON.stringify(normalizeCommandDefinitions(a))===JSON.stringify(normalizeCommandDefinitions(b));
function retryable(error) {
  const status=Number(error?.status??error?.httpStatus);
  if(status===429||status>=500&&status<=599)return true;
  if(status>=400&&status<=499)return false;
  return ['ECONNRESET','ECONNREFUSED','ETIMEDOUT','EAI_AGAIN','ENETUNREACH',
    'UND_ERR_CONNECT_TIMEOUT','UND_ERR_SOCKET','UND_ERR_HEADERS_TIMEOUT'].includes(error?.code)||error?.name==='TypeError';
}

/** A separate bounded queue keeps registration REST requests outside security
 * locks. Guild membership comes from the connected client's actual cache, never
 * from a user-supplied override. Runtime registration needs no test guild ID. */
export function createGuildCommandSync(client,{applicationId,log=defaultLog,payloads=getCommandPayloads,
  maxPending=10_000,maxConcurrent=1,maxAttempts=3,baseDelayMs=1000,maxDelayMs=30_000,
  random=Math.random,setTimeout:timer=setTimeout,clearTimeout:cancelTimer=clearTimeout}={}) {
  for(const [name,value] of Object.entries({maxPending,maxConcurrent,maxAttempts,baseDelayMs,maxDelayMs}))
    if(!Number.isSafeInteger(value)||value<1)throw new Error(`Invalid command sync ${name}`);
  if(maxConcurrent>10||maxAttempts>10||maxPending>100_000||baseDelayMs>maxDelayMs||maxDelayMs>300_000||
      applicationId!==undefined&&!validId(applicationId)||typeof payloads!=='function'||typeof log!=='function'||
      typeof random!=='function'||typeof timer!=='function'||typeof cancelTimer!=='function')throw new Error('Invalid command sync configuration');
  const states=new Map(),queue=[],idleWaiters=[];let active=0,stopped=false;
  const safeLog=(level,event,fields)=>{
    try {log(level,event,redactSecrets(fields,typeof client?.token==='string'?[client.token]:[]));}catch { /* Logging cannot stall the registration queue. */ }
  };
  function identity() {
    const own=client?.user?.id,live=client?.application?.id,configured=applicationId??live;
    if(!validId(own)||!validId(live)||!validId(configured)||live!==configured)
      throw new Error('Bot application identity is unavailable or mismatched');
    if(typeof client.rest?.get!=='function'||typeof client.rest?.put!=='function')throw new Error('Discord REST is unavailable');
    return configured;
  }
  const member=guildId=>validId(guildId)&&client?.guilds?.cache?.has(guildId)===true;

  function idle() {
    if(active===0&&states.size===0)for(const resolve of idleWaiters.splice(0))resolve();
  }
  function discard(state) {
    if(state.timer!==null){cancelTimer(state.timer);state.timer=null;}
    if(states.get(state.guildId)===state)states.delete(state.guildId);
  }
  const current=state=>!stopped&&!state.cancelled&&states.get(state.guildId)===state&&member(state.guildId);
  function drain() {
    if(stopped||typeof client.isReady==='function'&&!client.isReady())return;
    while(active<maxConcurrent&&queue.length) {
      const state=queue.shift();state.queued=false;
      if(!current(state)){discard(state);continue;}
      state.active=true;active++;
      void run(state);
    }
    idle();
  }
  async function run(state) {
    let retry=false;
    try {
      const appId=identity();
      state.attempts++;
      const route=Routes.applicationGuildCommands(appId,state.guildId);
      const existing=await client.rest.get(route,{signal:state.controller.signal});
      if(!current(state))return;
      if(same(existing,state.payload)) {
        safeLog('info','guild_commands_current',{guildId:state.guildId,count:state.payload.length});return;
      }
      // Recheck identity/membership immediately before a mutating API call.
      if(identity()!==appId||!current(state))return;
      await client.rest.put(route,{body:structuredClone(state.payload),signal:state.controller.signal});
      if(current(state))safeLog('info','guild_commands_registered',{guildId:state.guildId,count:state.payload.length});
    } catch(error) {
      if(current(state)) {
        retry=state.attempts<maxAttempts&&retryable(error);
        safeLog(retry?'warn':'error','guild_command_registration_failed',{
          guildId:state.guildId,attempt:state.attempts,retry,
          error:String(redactSecrets(String(error?.message||error),typeof client?.token==='string'?[client.token]:[])).slice(0,250)});
      }
    } finally {
      state.active=false;active--;
      if(retry&&current(state)) {
        const sample=Number(random()),jitter=Number.isFinite(sample)?Math.max(0,Math.min(1,sample)):0;
        const delay=Math.min(maxDelayMs,Math.round(baseDelayMs*2**Math.max(0,state.attempts-1)*(1+jitter*0.2)));
        state.controller=new AbortController();
        state.timer=timer(()=>{
          state.timer=null;
          if(current(state)){state.queued=true;queue.push(state);drain();}
          else {discard(state);idle();}
        },delay);
        state.timer?.unref?.();
      } else discard(state);
      drain();idle();
    }
  }
  function enqueue(guildId) {
    if(stopped||!member(guildId))return false;
    if(states.has(guildId)){drain();return true;}
    if(states.size>=maxPending) {
      safeLog('error','guild_command_registration_capacity',{guildId,maxPending});return false;
    }
    let payload;
    try {identity();payload=structuredClone(payloads());normalizeCommandDefinitions(payload);}
    catch(error){safeLog('error','guild_command_registration_rejected',{guildId,error:String(error?.message||error).slice(0,200)});return false;}
    const state={guildId,payload,attempts:0,queued:true,active:false,timer:null,cancelled:false,controller:new AbortController()};
    states.set(guildId,state);queue.push(state);drain();return true;
  }
  function remove(guildId) {
    const state=states.get(guildId);if(!state)return false;
    state.cancelled=true;state.controller.abort();discard(state);
    for(let index=queue.length-1;index>=0;index--)if(queue[index]===state)queue.splice(index,1);
    drain();idle();return true;
  }
  function stop() {
    if(stopped)return;stopped=true;
    for(const state of states.values()){state.cancelled=true;state.controller.abort();if(state.timer!==null)cancelTimer(state.timer);}
    states.clear();queue.length=0;idle();
  }
  return {enqueue,remove,stop,whenIdle:()=>active===0&&states.size===0?Promise.resolve():new Promise(resolve=>idleWaiters.push(resolve)),
    stateSizes:()=>({pending:states.size,queued:queue.length,active,retries:[...states.values()].filter(state=>state.timer!==null).length,stopped})};
}
