import {automodStatus} from './automod.js';
import {Events,AuditLogEvent as A} from 'discord.js';
import {getPool} from '../db.js';
import {withGuildLock} from '../defense-lock.js';
import {quarantineMember} from '../security/quarantine.js';
import {sendSecurityAlert} from '../alerts/dispatcher.js';
import {log} from '../logger.js';

export function watchGateway(client,monitor,changed){
  function watch(event,callback){
    client.on(event,(...args)=>Promise.resolve().then(()=>callback(...args))
      .catch(()=>log('warn','gateway_check_failed',{event})));
  }
  const timers=new Map();
  async function checkRules(guild){
    if(!guild)return;
    await withGuildLock(guild.id,async db=>{
      const [[tracked]]=await db.execute('SELECT slot FROM managed_automod_rules WHERE guild_id=? LIMIT 1',[guild.id]);
      if(!tracked)return;
      const status=await automodStatus(guild,db);
      if(status.includes('manual review required'))await sendSecurityAlert(guild,'antinuke',status,{throttleKey:'rule-drift',throttleMs:60000});
    });
  }
  for(const event of [Events.AutoModerationRuleCreate,Events.AutoModerationRuleUpdate,Events.AutoModerationRuleDelete]){
    watch(event,(old,updated)=>{
      const guild=(updated||old)?.guild;
      if(!guild||timers.has(guild.id))return;
      timers.set(guild.id,setTimeout(()=>{
        timers.delete(guild.id);
        checkRules(guild).catch(()=>log('warn','automod_sync_failed',{guildId:guild.id}));
      },2000).unref());
    });
  }
  setInterval(async()=>{
    for(const guild of client.guilds.cache.values())
      await checkRules(guild).catch(()=>log('warn','automod_sync_failed',{guildId:guild.id}));
  },900000).unref();
  const audit=(obj,action)=>monitor.correlate(obj,action,A[action]);
  watch(Events.GuildBanAdd,ban=>audit({guild:ban.guild,id:ban.user.id},A.MemberBanAdd));
  watch(Events.GuildMemberRemove,m=>audit(m,A.MemberKick));
  watch(Events.GuildIntegrationsUpdate,async guild=>{
    const audit=await guild.fetchAuditLogs({type:A.IntegrationCreate,limit:5});
    const entries=audit.entries.filter(e=>e.action===A.IntegrationCreate&&e.executorId&&e.targetId&&Math.abs(Date.now()-e.createdTimestamp)<5000);
    for(const entry of entries.values())await monitor.correlate({guild,id:entry.targetId},A.IntegrationCreate,'IntegrationCreate');
  });
  watch(Events.GuildMemberAdd,m=>{if(m.user.bot)return audit(m,A.BotAdd);});
  for(const [event,action] of [[Events.ChannelCreate,A.ChannelCreate],[Events.ChannelUpdate,A.ChannelUpdate],
    [Events.GuildRoleCreate,A.RoleCreate],[Events.GuildRoleUpdate,A.RoleUpdate]]){
    watch(event,(before,after)=>{
      const obj=after||before;
      if(!obj.guild||obj.isThread?.())return;
      changed(obj.guild);
      return audit(obj,action);
    });
  }
  watch(Events.WebhooksUpdate,channel=>Promise.all([A.WebhookCreate,A.WebhookUpdate,A.WebhookDelete]
    .map(action=>audit(channel,action))));
  watch(Events.GuildMemberUpdate,async(before,member)=>{
    if(before.roles.cache.size===member.roles.cache.size&&before.roles.cache.every(r=>member.roles.cache.has(r.id)))return;
    const guild=member.guild;
    const [[row]]=await getPool().execute("SELECT role_id FROM quarantined_members WHERE guild_id=? AND user_id=? AND status='active'",[guild.id,member.id]);
    if(!row)return;
    await withGuildLock(guild.id,async db=>{
      const [[active]]=await db.execute("SELECT role_id FROM quarantined_members WHERE guild_id=? AND user_id=? AND status='active'",[guild.id,member.id]);
      if(!active)return;
      const live=await guild.members.fetch({user:member.id,force:true});
      if(live.roles.cache.has(active.role_id)&&!live.roles.cache.some(r=>!r.managed&&r.id!==active.role_id&&r.id!==guild.id))return;
      await sendSecurityAlert(guild,'antinuke','Quarantine membership changed for '+member.id+'. Rechecking isolation.');
      await quarantineMember(guild,member.id,{source:'reconcile',db});
    },{priority:90});
  });
  watch(Events.GuildRoleUpdate,async(before,role)=>{
    if(role.permissions.bitfield===0n)return;
    const [[row]]=await getPool().execute('SELECT guild_id FROM guild_security WHERE guild_id=? AND quarantine_role_id=? AND quarantine_enabled=1',[role.guild.id,role.id]);
    if(row)await sendSecurityAlert(role.guild,'antinuke','Quarantine role '+role.id+' gained permissions. Review immediately.');
  });
}
