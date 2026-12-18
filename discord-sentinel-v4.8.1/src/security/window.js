import {createClient} from 'redis';
import {log} from '../logger.js';

// Two independent windows in one Redis cluster hash slot. Discord audit IDs
// deduplicate Gateway + REST deliveries. SQL remains authoritative after outages.
export const WINDOW=`
local out={}
local now=tonumber(ARGV[1])
for i,key in ipairs(KEYS) do
 redis.call('ZREMRANGEBYSCORE',key,'-inf',now-60001)
 redis.call('ZADD',key,'NX',ARGV[2],ARGV[3])
 redis.call('ZREMRANGEBYRANK',key,0,-4097)
 redis.call('PEXPIRE',key,120000)
 out[i]=redis.call('ZCARD',key)
end
return out`;
let redis;
export function startWindows(){
  if(!process.env.REDIS_URL)return;
  redis=createClient({url:process.env.REDIS_URL,disableOfflineQueue:true,commandsQueueMaxLength:1024,
    socket:{connectTimeout:1500}});
  redis.on('error',()=>log('warn','redis_unavailable_sql_active',{}));
  void redis.connect().catch(()=>log('warn','redis_connection_failed',{}));
}
export function stopWindows(){if(redis?.isOpen)redis.destroy();}
export async function countAudit(event,client=redis,now=Date.now()){
  if(!client?.isReady||!event.actorId||event.occurredAt<now-60000||event.occurredAt>now+5000)return null;
  const prefix='spectrum:{'+event.guildId+'}:';
  const [actor,guild]=await client.eval(WINDOW,{keys:[prefix+event.actorId,prefix+'all'],
    arguments:[String(now),String(Math.min(now,event.occurredAt)),event.id]});
  return {actor,guild};
}
