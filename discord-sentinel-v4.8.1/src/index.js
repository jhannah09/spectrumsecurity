import { Client, GatewayIntentBits, Events, MessageFlags, Options } from 'discord.js';
import { loadConfig } from './config.js';
import { verificationEnabled } from './feature-flags.js';
import {heat} from './security/heat.js';
import {handleShortcut} from './discord/shortcuts.js';
import {startWindows,stopWindows} from './security/window.js';
import { getPool, guildConfig, auditEvent, closePool } from './db.js';
import { clearMemberSession, cleanupSessions } from './verification-store.js';
import { startWebServer } from './web/server.js';
import { handleVerificationInteraction, repairGrants, validateGateRoles } from './discord/verification.js';
import { handleSecurityCommand } from './discord/commands.js';
import { handleNewChannel } from './discord/protection.js';
import { log } from './logger.js';
import { withGuildLock } from './defense-lock.js';
import { ensureDefense, defenseConfig, cleanupDefense,savePolicy } from './defense-store.js';
import { handleAuditEntry, handleDefenseJoin, reconcileDefense, notifyDefense } from './discord/defense.js';
import { handleDefenseCommand } from './discord/defense-commands.js';
import { createTokenGuard, formatTokenAlert } from './discord/token-guard.js';
import { verifyApplicationIdentity } from './identity.js';
import { onMemberRaidSignal, expireRaidStates, purgeRaidCounters } from './security/raid.js';
import { onMessageSecurity, pruneSpamCounters } from './security/spam.js';
import {onBotMessageSecurity,pruneBotSpamCounters} from './security/bot-spam.js';
import { handleAutomodCommand } from './discord/automod.js';
import { queueJoinAlert, pruneAlertState, stopAlertBatches } from './alerts/dispatcher.js';
import {handleRecoveryCommand} from './discord/recovery-commands.js';
import {assertSafeChannelRoleOverwrites} from './discord/membership-policy.js';
import {quarantineMember,reconcileQuarantines} from './security/quarantine.js';
import {createGuildCommandSync} from './discord/guild-command-sync.js';
import {createDeletionAuditMonitor} from './discord/deletion-audit.js';
import {reconcileSpamCleanup,stopSpamCleanup} from './security/spam-cleanup.js';
import {createAutoLogSetup} from './alerts/auto-log-setup.js';
import {onModerationAuditEntry,pruneModerationLogs,stopModerationLogs} from './alerts/moderation-events.js';

const config = loadConfig();
const client = new Client({
  intents:[GatewayIntentBits.Guilds,GatewayIntentBits.GuildMembers,GatewayIntentBits.GuildModeration,GatewayIntentBits.GuildMessages,GatewayIntentBits.GuildWebhooks,GatewayIntentBits.GuildIntegrations,GatewayIntentBits.AutoModerationConfiguration,
    ...(config.tokenLeakGuard||process.env.HEAT_CONTENT==='true'?[GatewayIntentBits.MessageContent]:[])],
  allowedMentions:{parse:[]},
  // Only a small member cache is needed for join events and verification.
  makeCache:Options.cacheWithLimits({
    ...Options.DefaultMakeCacheSettings,
    MessageManager:0, PresenceManager:0,
    GuildMemberManager:{maxSize:150,keepOverLimit:(member)=>member.id===member.client.user?.id}
  }),
  sweepers:{...Options.DefaultSweeperSettings,messages:{interval:300,lifetime:600}}
});

let commandSync,autoLogSetup;
import {watchGateway} from './discord/live-watch.js';
const deletionAudit=createDeletionAuditMonitor();
import {startRecovery,scheduleBaseline} from './recovery/automatic.js';
watchGateway(client,deletionAudit,scheduleBaseline);
client.once(Events.ClientReady,async (ready) => {
  startWindows();
  startRecovery(ready,config.recoveryKeys);
  log('info','bot_ready',{username:ready.user.tag,guildCount:ready.guilds.cache.size});
  commandSync=createGuildCommandSync(ready,{applicationId:config.applicationId});
  autoLogSetup=createAutoLogSetup(ready,{afterSetup:async(guild,result)=>{
    if(result?.errors?.length)return;
    await withGuildLock(guild.id,async db=>{
      const [[destination]]=await db.execute("SELECT channel_id FROM guild_log_channels WHERE guild_id=? AND category='antinuke'",[guild.id]);
      const current=await defenseConfig(guild.id,db);
      if(destination&&current&&current.policy.alertChannelId===null)
        await savePolicy(guild.id,{...current.policy,alertChannelId:destination.channel_id},db);
    },{priority:20});
  }});
  for (const guild of ready.guilds.cache.values()) {
    commandSync.enqueue(guild.id);
    try { await withGuildLock(guild.id,db=>ensureDefense(guild.id,db)); }
    catch(error) {log('error','defense_initialization_failed',{guildId:guild.id,error:error.message});}
    autoLogSetup.enqueue(guild.id);
  }
  try { await repairGrants(client); }
  catch (error) {log('error','initial_grant_repair_failed',{error:error.message});}
});

client.on(Events.GuildMemberAdd,async (member) => {
  try {
    const config=await guildConfig(member.guild.id);
    void queueJoinAlert(member,config||{}).catch(error=>
      log('warn','join_alert_failed',{guildId:member.guild.id,error:error.message}));
    // Fast distinct-member telemetry can request urgent containment while joins
    // are waiting for their role API calls; do not await its lock inside a lock.
    const raidCheck=config?.enabled ? onMemberRaidSignal(member,config).catch(error=>
      log('error','join_signal_failed',{guildId:member.guild.id,error:error.message})) : Promise.resolve();
    await withGuildLock(member.guild.id,async db=>{
    await ensureDefense(member.guild.id,db);
    await handleDefenseJoin(member,db);
    const [[security]] = await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[member.guild.id]);
    const current = await member.guild.members.fetch({user:member.id,force:true});
    if (current.joinedTimestamp!==member.joinedTimestamp) return;
    const [[quarantine]]=await db.execute(`SELECT status FROM quarantined_members WHERE guild_id=? AND user_id=? AND status<>'released'`,[member.guild.id,member.id]);
    if(quarantine) {
      await quarantineMember(member.guild,member.id,{source:'rejoin',db});
      return;
    }
    // With VERIFICATION_ENABLED=false members could never complete verification, so a
    // gate left enabled in the database must not assign the Unverified role.
    if (!verificationEnabled() || !security?.enabled) return;
    // Duplicated join deliveries must not invalidate a challenge for this same
    // membership, while old/unbound challenges remain invalid after a rejoin.
    await db.execute(`DELETE FROM captcha_sessions WHERE guild_id=? AND user_id=?
      AND (membership_ms IS NULL OR membership_ms<>?)`,[member.guild.id,member.id,current.joinedTimestamp]);
    const roles = await member.guild.roles.fetch();
    const role = roles.get(security.unverified_role_id);
    validateGateRoles(member.guild,role,roles.get(security.verified_role_id),{quarantineRoleId:security.quarantine_role_id});
    await assertSafeChannelRoleOverwrites(member.guild,[role.id,security.verified_role_id,security.quarantine_role_id].filter(Boolean));
    if (!current.roles.cache.has(role.id)) {
      try {
        await current.roles.add(role,'Spectrum Security join gate: unverified member');
        const latest=await member.guild.roles.fetch();
        validateGateRoles(member.guild,latest.get(role.id),latest.get(security.verified_role_id),{quarantineRoleId:security.quarantine_role_id});
        await assertSafeChannelRoleOverwrites(member.guild,[role.id,security.verified_role_id,security.quarantine_role_id].filter(Boolean));
      } catch(error) {
        try {
          const latest=await member.guild.roles.fetch(),unverified=latest.get(role.id);
          let safe=unverified?.editable&&!unverified.managed&&unverified.permissions.bitfield===0n;
          if(safe)try {await assertSafeChannelRoleOverwrites(member.guild,[role.id]);}catch {safe=false;}
          if(!safe&&unverified?.editable) await current.roles.remove(role.id,'Spectrum Security: remove unsafe join-gate grant');
        } catch(cleanup) {log('error','unsafe_join_grant_needs_review',{guildId:member.guild.id,userId:member.id,error:cleanup.message});}
        throw error;
      }
    }
    await auditEvent(member.guild.id,member.id,'member_gated');
    });
    await raidCheck;
  } catch (error) {
    log('error','member_gate_failed',{guildId:member.guild.id,userId:member.id,error:error.message});
  }
});

const registerJoinedGuild=async guild=>{
  if(client.isReady())commandSync?.enqueue(guild.id);
  try {await withGuildLock(guild.id,db=>ensureDefense(guild.id,db));}
  catch(error) {log('error','defense_initialization_failed',{guildId:guild.id,error:error.message});}
  if(client.isReady())autoLogSetup?.enqueue(guild.id);
};
client.on(Events.GuildCreate,registerJoinedGuild);
client.on(Events.GuildAvailable,registerJoinedGuild);
client.on(Events.GuildDelete,guild=>{commandSync?.remove(guild.id);autoLogSetup?.remove(guild.id);});
client.on(Events.GuildMemberRemove,async member=>{
  try {await withGuildLock(member.guild.id,async db=>{
    if (Number.isSafeInteger(member.joinedTimestamp)) {
      await db.execute('DELETE FROM captcha_sessions WHERE guild_id=? AND user_id=? AND membership_ms=?',
        [member.guild.id,member.id,member.joinedTimestamp]);
    } else {
      // A partial delayed leave must not erase a newer member's challenge.
      try {await member.guild.members.fetch({user:member.id,force:true});}
      catch(error) {if(error.code===10007) await clearMemberSession(member.guild.id,member.id);else throw error;}
    }
  });}
  catch(error) {log('error','member_session_invalidation_failed',{guildId:member.guild.id,error:error.message});}
});
client.on(Events.GuildAuditLogEntryCreate,async (entry,guild)=>{
  const results=await Promise.allSettled([handleAuditEntry(entry,guild),onModerationAuditEntry(entry,guild)]);
  for(let index=0;index<results.length;index++)if(results[index].status==='rejected')
    log('error',index===0?'audit_defense_failed':'moderation_log_failed',
      {guildId:guild.id,error:results[index].reason?.message||String(results[index].reason)});
});
const tokenGuard = createTokenGuard({ownToken:config.token,enabled:config.tokenLeakGuard,log,
  onAlert:async metadata=>{
    const guild=client.guilds.cache.get(metadata.guildId);
    if (!guild) return;
    const conf=await defenseConfig(guild.id);
    const alert=formatTokenAlert(metadata);
    await notifyDefense(guild,`**Token exposure · ${alert.severity}**\nChannel ID: ${metadata.channelId}\nMessage ID: ${metadata.messageId}\n${alert.message}`,conf?.policy);
    await auditEvent(guild.id,metadata.authorId,'credential_exposure',metadata);
  }
});
client.on(Events.MessageCreate,async message=>{
  const results=await Promise.allSettled([tokenGuard.handleMessage(message),onMessageSecurity(message),onBotMessageSecurity(message),heat.observe(message)]);
  for(const result of results) if(result.status==='rejected')
    log('error','message_security_failed',{guildId:message.guildId,error:result.reason});
});

client.on(Events.ChannelCreate,async (channel) => {
  try {await handleNewChannel(channel);}
  catch (error) {log('error','new_channel_handler_failed',{error:error.message});}
});
client.on(Events.ChannelDelete,channel=>{
  void deletionAudit.onChannelDelete(channel).catch(error=>
    log('error','channel_delete_defense_failed',{guildId:channel.guild?.id,error:error.message}));
});
client.on(Events.GuildRoleDelete,role=>{
  void deletionAudit.onRoleDelete(role).catch(error=>
    log('error','role_delete_defense_failed',{guildId:role.guild?.id,error:error.message}));
});

client.on(Events.InteractionCreate,async (interaction) => {
  try {
    if (await handleRecoveryCommand(interaction)) return;
    if (await handleAutomodCommand(interaction)) return;
    if (await handleShortcut(interaction)) return;
    if (await handleDefenseCommand(interaction)) return;
    if (!verificationEnabled() && interaction.isChatInputCommand?.() && interaction.commandName==='security' &&
        ['init','protect'].includes(interaction.options.getSubcommand())) {
      await interaction.reply({content:'The verification gate is disabled on this deployment (VERIFICATION_ENABLED=false). Anti-nuke, raid, spam and recovery protection are unaffected.',flags:MessageFlags.Ephemeral});
      return;
    }
    if (await handleSecurityCommand(interaction)) {
      if(interaction.commandName==='security'&&['init','protect'].includes(interaction.options.getSubcommand()))
        autoLogSetup?.enqueue(interaction.guildId);
      return;
    }
    await handleVerificationInteraction(interaction);
  } catch (error) {
    log('error','interaction_failed',{
      guildId:interaction.guildId ?? null,userId:interaction.user?.id ?? null,error:error.message
    });
    const msg = {content:'An internal error occurred. Please contact a server administrator.',flags:MessageFlags.Ephemeral};
    try {
      if (interaction.deferred || interaction.replied) await interaction.editReply(msg.content);
      else if (interaction.isRepliable()) await interaction.reply(msg);
    } catch { /* interaction may already have expired */ }
  }
});

// Bounded reconciliation; do not start overlapping workers during API delays.
let repairing = false;
// Cheap bounded housekeeping; no per-member timers or persistent timer state.
const cleanupTimer = setInterval(async ()=>{
  try {
    await cleanupSessions();
    await getPool().execute('DELETE FROM sentinel_verification_cases WHERE expires_at<=UTC_TIMESTAMP(3) LIMIT 5000');
    await cleanupDefense();
  } catch(error) {log('warn','session_cleanup_failed',{error:error.message});}
},6*60*60_000);
cleanupTimer.unref();
const memoryTimer=setInterval(()=>{purgeRaidCounters();pruneSpamCounters();heat.prune(Date.now());pruneBotSpamCounters();pruneAlertState();pruneModerationLogs();},60_000);
memoryTimer.unref();
const reconcileTimer = setInterval(async () => {
  if (repairing || !client.isReady()) return;
  repairing = true;
  try {await expireRaidStates();await reconcileDefense(client);await reconcileQuarantines(client);await repairGrants(client);} catch(error) {
    log('error','grant_repair_worker_failed',{error:error.message});
  }
  try {await reconcileSpamCleanup(client);} catch(error) {
    log('error','spam_cleanup_reconcile_failed',{error:error.message});
  } finally {repairing = false;}
},30_000);
reconcileTimer.unref();

let stopping = false;
let webServer;
async function shutdown(signal) {
  if (stopping) return;
  stopping = true;
  log('info','shutting_down',{signal});
  stopWindows();
  clearInterval(reconcileTimer);
  clearInterval(cleanupTimer);
  clearInterval(memoryTimer);
  stopAlertBatches();
  commandSync?.stop();
  autoLogSetup?.stop();
  stopModerationLogs();
  deletionAudit.stop();
  stopSpamCleanup();
  client.destroy();
  if (webServer) await new Promise(resolve => webServer.close(resolve));
  await closePool();
  process.exit(0);
}
process.on('SIGINT',()=>void shutdown('SIGINT'));
process.on('SIGTERM',()=>void shutdown('SIGTERM'));
process.on('unhandledRejection',error=>log('error','unhandled_rejection',{error:String(error)}));

try {
  await getPool().query('SELECT hold FROM defense_guilds LIMIT 1');
  await getPool().query('SELECT raid_mode FROM guild_security LIMIT 1');
  await getPool().query('SELECT membership_ms FROM captcha_sessions LIMIT 1');
  await getPool().query('SELECT slot FROM managed_automod_rules LIMIT 1');
  await getPool().query('SELECT id FROM recovery_restore_plans LIMIT 1');
  await getPool().query('SELECT guild_id FROM spectrum_automation LIMIT 1');
  await getPool().query('SELECT guild_id FROM spectrum_baselines LIMIT 1');
  await getPool().query('SELECT guild_id FROM spectrum_rollbacks LIMIT 1');
  await getPool().query('SELECT guild_id FROM panic_states LIMIT 1');
  await getPool().query('SELECT id FROM sentinel_verification_cases LIMIT 1');
  await getPool().query('SELECT status FROM quarantined_members LIMIT 1');
  await getPool().query('SELECT status FROM defense_bot_actions LIMIT 1');
  const [[spamSchema]]=await getPool().execute(`SELECT COLUMN_TYPE AS type FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='guild_security' AND COLUMN_NAME='spam_action'`);
  if(!spamSchema?.type?.includes("'ban'"))throw new Error('Database migration 011 is required; run npm run migrate before starting');
  const [[scoreSchema]]=await getPool().execute(`SELECT COUNT(*) AS total FROM information_schema.COLUMNS
    WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='guild_security'
    AND COLUMN_NAME IN ('spam_score_threshold','spam_score_window_seconds')`);
  if(Number(scoreSchema?.total)!==2)throw new Error('Database migration 012 is required; run npm run migrate before starting');
  await getPool().query('SELECT spam_delete_messages FROM guild_security LIMIT 1');
  await getPool().query('SELECT status,payload FROM spam_cleanup_jobs LIMIT 1');
  await getPool().query('SELECT status,channel_id FROM guild_log_channel_plans LIMIT 1');
  await verifyApplicationIdentity(config);
  await client.login(config.token);
  if (verificationEnabled()) webServer = await startWebServer(client);
  else log('info','verification_disabled',{message:'VERIFICATION_ENABLED=false: web server, OAuth, Turnstile and the join gate are off. Raid detection, spam scoring and quarantine need the gate record created by /security init and stay inactive; audit-log anti-nuke, recovery, logging and the hardening audit are active'});
} catch(error) {
  log('error','startup_failed',{error});
  clearInterval(reconcileTimer); clearInterval(cleanupTimer);
  clearInterval(memoryTimer);
  deletionAudit.stop();
  stopSpamCleanup();
  autoLogSetup?.stop();
  stopModerationLogs();
  client.destroy(); await closePool(); process.exitCode=1;
}
