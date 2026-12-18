import {autoCreateLogChannels} from './auto-channels.js';
import {log as defaultLog,sanitizeText} from '../logger.js';
import {redactSecrets} from '../core/secrets.js';

const ID=/^[1-9]\d{15,21}$/;
const validId=value=>typeof value==='string'&&ID.test(value);
function transient(error) {
  const status=Number(error?.status??error?.httpStatus);
  if(status===429||status>=500&&status<600)return true;
  if(status>=400&&status<500)return false;
  return ['ECONNRESET','ECONNREFUSED','ETIMEDOUT','EAI_AGAIN','ENETUNREACH','UND_ERR_CONNECT_TIMEOUT','UND_ERR_SOCKET'].includes(error?.code);
}
/** Connected guilds are discovered directly. This queue never fabricates a
 * gate configuration or retries a possibly completed channel creation. */
export function createAutoLogSetup(client,services={}) {
  const setup=services.autoCreateLogChannels||autoCreateLogChannels,log=services.log||defaultLog,
    timer=services.setTimeout||setTimeout,cancel=services.clearTimeout||clearTimeout;
  const maxPending=services.maxPending??1000,maxConcurrent=services.maxConcurrent??1,
    maxAttempts=services.maxAttempts??3,baseDelayMs=services.baseDelayMs??1000;
  for(const [key,value] of Object.entries({maxPending,maxConcurrent,maxAttempts,baseDelayMs}))
    if(!Number.isSafeInteger(value)||value<1)throw new Error(`Invalid auto-log queue ${key}`);
  if(maxPending>10_000||maxConcurrent>4||maxAttempts>3||baseDelayMs>30_000)throw new Error('Auto-log queue bounds exceeded');
  const states=new Map(),queue=[],waiters=[];let active=0,stopped=false;
  const member=id=>validId(id||'')&&client?.guilds?.cache?.has(id)===true;
  const ready=()=>typeof client?.isReady!=='function'||client.isReady();
  const current=state=>!stopped&&!state.cancelled&&states.get(state.guildId)===state&&member(state.guildId);
  const message=error=>sanitizeText(String(redactSecrets(String(error?.message||error),typeof client?.token==='string'?[client.token]:[]))).slice(0,250);
  const report=(level,event,fields)=>{try{log(level,event,fields);}catch { /* Logging cannot stall security work. */ }};
  function idle(){if(!active&&!states.size)for(const resolve of waiters.splice(0))resolve();}
  function discard(state) {
    if(state.timer!==null){cancel(state.timer);state.timer=null;}
    if(states.get(state.guildId)===state)states.delete(state.guildId);
  }
  function drain() {
    if(stopped||!ready())return;
    while(active<maxConcurrent&&queue.length) {
      const state=queue.shift();state.queued=false;
      if(!current(state)){discard(state);continue;}
      state.active=true;active++;void run(state);
    }
    idle();
  }
  async function run(state) {
    let retry=false;
    try {
      state.attempts++;
      const guild=client.guilds.cache.get(state.guildId),fresh=await guild.fetch();
      if(!current(state))return;
      if(!fresh||fresh.id!==state.guildId||!validId(fresh.ownerId||'')||!validId(fresh.client?.user?.id||'')||
          fresh.client.user.id!==client.user?.id)throw new Error('Fresh auto-log guild or bot identity is unavailable');
      const result=await setup(fresh,fresh.ownerId);
      if(current(state)&&typeof services.afterSetup==='function')await services.afterSetup(fresh,result);
      if(current(state))report(result?.errors?.length?'warn':'info',result?.errors?.length?'auto_log_setup_needs_review':'auto_log_setup_complete',
        {guildId:state.guildId,created:result?.created?.length||0,reused:result?.reused?.length||0,
          errors:(result?.errors||[]).slice(0,10).map(message)});
    } catch(error) {
      if(current(state)) {
        retry=state.attempts<maxAttempts&&transient(error);
        report(retry?'warn':'error','auto_log_setup_failed',{guildId:state.guildId,attempt:state.attempts,retry,error:message(error)});
      }
    } finally {
      state.active=false;active--;
      if(retry&&current(state)) {
        state.timer=timer(()=>{state.timer=null;if(current(state)){state.queued=true;queue.push(state);drain();}else{discard(state);idle();}},
          Math.min(30_000,baseDelayMs*2**(state.attempts-1)));
        state.timer?.unref?.();
      } else discard(state);
      drain();idle();
    }
  }
  function enqueue(guildId) {
    if(stopped||!member(guildId))return false;
    if(states.has(guildId)){drain();return true;}
    if(states.size>=maxPending){report('warn','auto_log_setup_capacity',{guildId,maxPending});return false;}
    const state={guildId,attempts:0,queued:true,active:false,cancelled:false,timer:null};
    states.set(guildId,state);queue.push(state);drain();return true;
  }
  function remove(guildId) {
    const state=states.get(guildId);if(!state)return false;
    state.cancelled=true;discard(state);
    for(let index=queue.length-1;index>=0;index--)if(queue[index]===state)queue.splice(index,1);
    drain();idle();return true;
  }
  function stop() {
    stopped=true;
    for(const state of states.values()){state.cancelled=true;if(state.timer!==null)cancel(state.timer);}
    states.clear();queue.length=0;idle();
  }
  return {enqueue,remove,stop,whenIdle:()=>!active&&!states.size?Promise.resolve():new Promise(resolve=>waiters.push(resolve)),
    stateSizes:()=>({pending:states.size,queued:queue.length,active,retries:[...states.values()].filter(state=>state.timer!==null).length,stopped})};
}
