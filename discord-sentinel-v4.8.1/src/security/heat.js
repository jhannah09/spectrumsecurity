import {createHmac,randomBytes} from 'node:crypto';
import {guildConfig} from '../db.js';
import {sendSecurityAlert} from '../alerts/dispatcher.js';

const secret=randomBytes(32);
export function createHeatMonitor({now=Date.now,config=guildConfig,alert=sendSecurityAlert,content=process.env.HEAT_CONTENT==='true'}={}){
  const rows=new Map(),traffic=new Map(),seen=new Map();
  const prune=at=>{
    for(const map of [rows,traffic,seen])for(const [key,row] of map)if(at-row.at>120000)map.delete(key);
  };
  async function observe(m){
    const guild=m.guild,webhook=m.webhookId;
    if(!guild||!m.channelId||!m.id||m.system||(!webhook&&(!m.author?.id||m.author.bot)))return;
    const at=now(),channel=guild.id+':'+m.channelId;
    if(seen.has(m.id)||seen.size>=50000)return;
    seen.set(m.id,{at});
    const cfg=await config(guild.id);
    if(!Number(cfg?.enabled)||!Number(cfg.spam_enabled))return;
    const id=webhook||m.author.id,key=guild.id+(webhook?':hook:':':member:')+id;
    if((!rows.has(key)&&rows.size>=10000)||(!traffic.has(channel)&&traffic.size>=5000))return;
    const t=traffic.get(channel)||{at,count:0,base:0};
    const elapsed=Math.max(0,at-t.at);
    if(elapsed>=10000){
      t.base=t.base*0.8+Math.min(100,t.count*10000/elapsed)*0.2;
      t.count=0;t.at=at;
    }
    t.count++;traffic.set(channel,t);
    const row=rows.get(key)||{at,heat:0,next:0};
    const body=content&&typeof m.content==='string'?m.content.trim().toLowerCase():'';
    const hash=body?createHmac('sha256',secret).update(body).digest('hex'):null;
    const repeated=!!hash&&hash===row.hash&&at-row.at<=10000;
    const extra=Math.min(3,Math.floor(body.length/400))+Math.min(3,(body.match(/\n/g)||[]).length)
      +Math.min(3,(body.match(/\p{Extended_Pictographic}|<a?:\w+:\d+>/gu)||[]).length)
      +Math.min(3,m.attachments?.size||0);
    const weight=1+extra+(repeated?2:0)+(/https?:\/\//i.test(body)?2:0)+Math.min(3,m.mentions?.users?.size||0);
    row.heat=row.heat*Math.exp(-Math.max(0,at-row.at)/10000)+weight;
    row.at=Math.max(at,row.at);row.hash=hash;rows.set(key,row);
    const threshold=Math.max(5,Number(cfg.spam_threshold)||10)+Math.min(5,Math.floor(t.base/10));
    if(row.heat>=threshold&&at>=row.next){
      row.next=at+30000;
      await alert(guild,'antinuke','Heat warning · '+(webhook?'webhook ':'member ')+id+' · score '+Math.floor(row.heat)+' · threshold '+threshold+'. Review recent activity.');
    }
    return {weight,threshold,heat:row.heat};
  }
  return {observe,prune};
}
export const heat=createHeatMonitor();
