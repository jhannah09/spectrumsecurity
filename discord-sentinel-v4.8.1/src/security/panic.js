import {PermissionFlagsBits as P,ChannelType} from 'discord.js';
import {randomUUID} from 'node:crypto';
import {withGuildLock} from '../defense-lock.js';
import {requireGuildOwner} from '../discord/owner-auth.js';

const send=P.SendMessages;
const locks=[P.SendMessages,P.SendMessagesInThreads,P.CreatePublicThreads,P.CreatePrivateThreads];
const field=['SendMessages','SendMessagesInThreads','CreatePublicThreads','CreatePrivateThreads'];
const mask=locks.reduce((all,bit)=>all|bit,0n);
export async function panicMode(interaction,action,confirm){
  if(!interaction.guild)throw Error('Use this command in a server.');
  const guild=await requireGuildOwner(interaction);
  if(!confirm)throw Error('No change made. Confirm the panic action to continue.');
  return withGuildLock(guild.id,async db=>{
    if(action==='start'){
      const [[state]]=await db.execute("SELECT status FROM panic_states WHERE guild_id=?",[guild.id]);
      if(state?.status==='active')return 'Panic mode is already active.';
      if(state&&state.status!=='ended')throw Error('A previous panic operation needs owner review before starting another.');
      const channels=await guild.channels.fetch(), saved=[];
      for(const channel of channels.values()){
        if(!channel||channel.isThread?.()||![ChannelType.GuildText,ChannelType.GuildAnnouncement,ChannelType.GuildForum,ChannelType.GuildMedia].includes(channel.type)||!channel.permissionsFor(guild.members.me)?.has(P.ManageChannels))continue;
        const row=channel.permissionOverwrites.cache.get(guild.id),allow=row?.allow.bitfield??0n,deny=row?.deny.bitfield??0n;
        if((deny&send)!==0n)continue;
        saved.push({id:channel.id,allow:String(allow&mask),deny:String(deny&mask)});
      }
      if(!saved.length||saved.length>500)throw Error('No eligible channels or more than 500 channels. Review permissions and retry.');
      const runId=randomUUID();
      await db.execute("INSERT INTO panic_states(guild_id,run_id,status,payload,actor_id,updated_ms) VALUES(?,?,'applying',?,?,?) ON DUPLICATE KEY UPDATE run_id=VALUES(run_id),status='applying',payload=VALUES(payload),actor_id=VALUES(actor_id),updated_ms=VALUES(updated_ms)",[guild.id,runId,JSON.stringify(saved),interaction.user.id,Date.now()]);
      const applied=[];
      try{
        for(const row of saved){
          const channel=channels.get(row.id),current=channel?.permissionOverwrites.cache.get(guild.id);
          if(!channel||((current?.deny.bitfield??0n)&send)!==0n)continue;
          await channel.permissionOverwrites.edit(guild.id,{SendMessages:false,SendMessagesInThreads:false,CreatePublicThreads:false,CreatePrivateThreads:false},{reason:'Spectrum Security panic '+runId});
          applied.push(row);
        }
        await db.execute("UPDATE panic_states SET status='active',updated_ms=? WHERE guild_id=? AND run_id=?",[Date.now(),guild.id,runId]);
        await db.execute("INSERT INTO security_events(guild_id,actor_id,event_type,details) VALUES(?,?,?,?)",[guild.id,interaction.user.id,'panic_started',JSON.stringify({runId,channels:applied.length})]).catch(()=>{});
        return `Panic mode active. ${applied.length} channels locked. Use /panic end to restore saved send permissions.`;
      }catch{
        await db.execute("UPDATE panic_states SET status='review',updated_ms=? WHERE guild_id=? AND run_id=?",[Date.now(),guild.id,runId]);
        await db.execute("INSERT INTO security_events(guild_id,actor_id,event_type,details) VALUES(?,?,?,?)",[guild.id,interaction.user.id,'panic_review',JSON.stringify({runId,applied:applied.length,total:saved.length})]).catch(()=>{});
        throw Error('Panic mode partially applied. Review channel permissions before retrying.');
      }
    }
    if(action!=='end')throw Error('Choose start or end.');
    const [[state]]=await db.execute("SELECT run_id,status,payload FROM panic_states WHERE guild_id=? FOR UPDATE",[guild.id]);
    if(!state||!['active','review','applying'].includes(state.status))return 'No active panic mode.';
    const channels=await guild.channels.fetch(),saved=JSON.parse(state.payload),failed=[];
    for(const row of saved){
      const channel=channels.get(row.id);if(!channel)continue;
      try{await restore(guild,channel,row,state.run_id)}catch{failed.push(row.id)}
    }
    await db.execute("UPDATE panic_states SET status=?,updated_ms=? WHERE guild_id=? AND run_id=?",[failed.length?'review':'ended',Date.now(),guild.id,state.run_id]);
    await db.execute("INSERT INTO security_events(guild_id,actor_id,event_type,details) VALUES(?,?,?,?)",[guild.id,interaction.user.id,failed.length?'panic_review':'panic_ended',JSON.stringify({runId:state.run_id,failed:failed.length})]);
    return failed.length?`${failed.length} changed channels need owner review.`:'Panic mode ended. Original send permissions were restored where the lockdown remained unchanged.';
  },{priority:100});
}
async function restore(guild,channel,row,runId){
  if(!channel)throw Error('Panic channel was deleted.');
  const current=channel.permissionOverwrites.cache.get(guild.id);
  const allow=BigInt(row.allow),deny=BigInt(row.deny);
  const currentAllow=current?.allow.bitfield??0n,currentDeny=current?.deny.bitfield??0n;
  if((currentAllow&mask)===allow&&(currentDeny&mask)===deny)return;
  if(!current||(currentDeny&mask)!==mask)throw Error('Channel permissions changed during panic mode.');
  const restoreBit=bit=>(allow&bit)!==0n?true:(deny&bit)!==0n?false:null;
  await channel.permissionOverwrites.edit(guild.id,Object.fromEntries(locks.map((bit,i)=>[field[i],restoreBit(bit)])),{reason:'Spectrum Security panic release '+runId});
}
