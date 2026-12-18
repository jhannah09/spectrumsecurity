import {
  ChannelType, MessageFlags, PermissionFlagsBits,
  SlashCommandBuilder
} from 'discord.js';
import { getPool, guildConfig, invalidateGuild, auditEvent } from '../db.js';
import { auditProtection, enableGate, protectExistingChannels } from './protection.js';
import { verificationPanel, validateGateRoles } from './verification.js';
import { withGuildLock } from '../defense-lock.js';
import { ensureDefense, defenseConfig, savePolicy } from '../defense-store.js';
import { activateRaid, stopRaid, getRaidState } from '../security/raid.js';
import { isActiveRaid } from '../security/raid-policy.js';
import { addAlertRoute,removeAlertRoute,listAlertRoutes,sendSecurityAlert,clearAlertRoutes } from '../alerts/dispatcher.js';
import { ALERT_CATEGORIES } from '../alerts/routing.js';
import { autoCreateLogChannels,getManagedLogChannels } from '../alerts/auto-channels.js';
import {assertVerifiedRole,assertSafeChannelRoleOverwrites} from './membership-policy.js';
import {setupQuarantine,quarantineMember,releaseQuarantine} from '../security/quarantine.js';
import {redactSecrets} from '../core/secrets.js';
import {requireGuildOwner,fetchGuildIdentity} from './owner-auth.js';
import {panicMode} from '../security/panic.js';

export const commandDefinitions = [
  new SlashCommandBuilder().setName('verify').setDescription('Start Cloudflare Turnstile verification.'),
  new SlashCommandBuilder().setName('security').setDescription('Manage the Spectrum Security join gate.')
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addSubcommand(s=>s.setName('panic').setDescription('Owner: lock down text channels or release a panic state.')
      .addStringOption(o=>o.setName('action').setDescription('Start or end the channel lockdown.').setRequired(true)
        .addChoices({name:'Start',value:'start'},{name:'End',value:'end'}))
      .addBooleanOption(o=>o.setName('confirm').setDescription('Confirm these channel permission changes.').setRequired(true)))
    .addSubcommand(s=>s.setName('init').setDescription('Create verification roles and a verification channel (gate remains disabled).'))
    .addSubcommand(s=>s.setName('protect').setDescription('Explicitly protect channels, then enable join verification.')
      .addBooleanOption(o=>o.setName('confirm').setDescription('I approve channel permission changes.').setRequired(true)))
    .addSubcommand(s=>s.setName('status').setDescription('View gate configuration and permission audit.'))
    .addSubcommand(s=>s.setName('whoami').setDescription('Show the fresh Discord server owner ID and your invoking user ID privately.'))
    .addSubcommand(s=>s.setName('panel').setDescription('Repost the verification button in the verification channel.'))
    .addSubcommand(s=>s.setName('settings').setDescription('Edit per-server verification and account-age settings.')
      .addIntegerOption(o=>o.setName('min_age_days').setDescription('Minimum account age (0–365 days)').setMinValue(0).setMaxValue(365))
      .addIntegerOption(o=>o.setName('captcha_timeout').setDescription('Verification link lifetime (60–1200 seconds)').setMinValue(60).setMaxValue(1200))
      .addIntegerOption(o=>o.setName('max_attempts').setDescription('Turnstile failed attempts (1–10)').setMinValue(1).setMaxValue(10)))
    .addSubcommand(s=>s.setName('disable').setDescription('Pause new join enforcement (existing channel denies remain).')
      .addBooleanOption(o=>o.setName('confirm').setDescription('I understand existing roles/overwrites remain.').setRequired(true)))
    .addSubcommand(s=>s.setName('raid-status').setDescription('Show live raid state and detection settings.'))
    .addSubcommand(s=>s.setName('raid-config').setDescription('Configure automated join-burst detection.')
      .addBooleanOption(o=>o.setName('enabled').setDescription('Enable or disable automated join-flood detection.'))
      .addStringOption(o=>o.setName('mode').setDescription('Observe alerts; enforce also pauses invites and verification.')
        .addChoices({name:'Observe',value:'observe'},{name:'Enforce',value:'enforce'}))
      .addIntegerOption(o=>o.setName('join_threshold').setDescription('Joins in window (5-100).').setMinValue(5).setMaxValue(100))
      .addIntegerOption(o=>o.setName('young_threshold').setDescription('Young accounts in window (3-100).').setMinValue(3).setMaxValue(100))
      .addIntegerOption(o=>o.setName('window').setDescription('Detection window in seconds (5-60).').setMinValue(5).setMaxValue(60))
      .addIntegerOption(o=>o.setName('duration').setDescription('Invite pause in seconds (60-3600).').setMinValue(60).setMaxValue(3600)))
    .addSubcommand(s=>s.setName('lockdown').setDescription('Start or end a manual Discord invite pause.')
      .addStringOption(o=>o.setName('action').setDescription('Start or end the emergency state').setRequired(true)
        .addChoices({name:'Start',value:'start'},{name:'End',value:'end'}))
      .addBooleanOption(o=>o.setName('confirm').setDescription('Confirm the invite pause change').setRequired(true)))
    .addSubcommand(s=>s.setName('spam-config').setDescription('Rate-based spam detection without message content.')
      .addBooleanOption(o=>o.setName('enabled').setDescription('Enable message-rate monitoring.'))
      .addBooleanOption(o=>o.setName('delete_messages').setDescription('Delete scored spam messages at the action threshold; independent of member action.'))
      .addIntegerOption(o=>o.setName('threshold').setDescription('Messages in the time window (5-100).').setMinValue(5).setMaxValue(100))
      .addIntegerOption(o=>o.setName('window').setDescription('Window in seconds (3-60).').setMinValue(3).setMaxValue(60))
      .addIntegerOption(o=>o.setName('score_threshold').setDescription('Spam-ban score required (60-600); each distinct burst adds up to 60.').setMinValue(60).setMaxValue(600))
      .addIntegerOption(o=>o.setName('score_window').setDescription('Seconds for each spam-burst score to decay to zero (10-120).').setMinValue(10).setMaxValue(120))
      .addStringOption(o=>o.setName('action').setDescription('Spam response: log, timeout, or ban. Separate from anti-nuke policy.')
        .addChoices({name:'Log member action (cleanup separate)',value:'log'},{name:'Timeout (5 minutes)',value:'timeout'},
          {name:'Ban (requires Ban Members)',value:'ban'})))
    .addSubcommand(s=>s.setName('alerts').setDescription('Set a private staff security alert channel.')
      .addChannelOption(o=>o.setName('channel').setDescription('Private text channel for alerts.'))
      .addBooleanOption(o=>o.setName('off').setDescription('Disable Discord channel alerts.')))
    .addSubcommand(s=>s.setName('alert-add').setDescription('Add a private alert channel for a security event category.')
      .addStringOption(o=>o.setName('category').setDescription('Which alerts should go to this channel?').setRequired(true)
        .addChoices(...ALERT_CATEGORIES.map(value=>({name:value,value}))))
      .addChannelOption(o=>o.setName('channel').setDescription('Private staff-only text channel.').setRequired(true)
        .addChannelTypes(ChannelType.GuildText)))
    .addSubcommand(s=>s.setName('alert-remove').setDescription('Remove one configured alert destination.')
      .addStringOption(o=>o.setName('category').setDescription('Category to remove.').setRequired(true)
        .addChoices(...ALERT_CATEGORIES.map(value=>({name:value,value}))))
      .addChannelOption(o=>o.setName('channel').setDescription('Configured channel to remove.').setRequired(true)
        .addChannelTypes(ChannelType.GuildText)))
    .addSubcommand(s=>s.setName('alert-list').setDescription('List all security alert channels and categories.'))
    .addSubcommand(s=>s.setName('alert-test').setDescription('Send a test message to configured alert destinations.')
      .addStringOption(o=>o.setName('category').setDescription('Choose a notification category.').setRequired(true)
        .addChoices(...ALERT_CATEGORIES.filter(value=>value!=='all').map(value=>({name:value,value})))))
    .addSubcommand(s=>s.setName('logs-setup').setDescription('Auto-create private channels for each security alert category.')
      .addBooleanOption(o=>o.setName('confirm').setDescription('Allow creation of five private log channels.').setRequired(true)))
    .addSubcommand(s=>s.setName('logs-status').setDescription('List Spectrum Security-managed private log channels.'))
    .addSubcommand(s=>s.setName('verified-role').setDescription('Owner: choose the safe role granted by future successful verifications.')
      .addRoleOption(o=>o.setName('role').setDescription('Unmanaged ordinary-access role below the bot; no moderation privileges.').setRequired(true))
      .addBooleanOption(o=>o.setName('confirm').setDescription('Approve changing the future verification reward role.').setRequired(true)))
    .addSubcommand(s=>s.setName('quarantine-setup').setDescription('Owner: create Quarantined role, private information channel, and access restrictions.')
      .addBooleanOption(o=>o.setName('confirm').setDescription('Approve creating resources and applying channel overwrites.').setRequired(true)))
    .addSubcommand(s=>s.setName('quarantine').setDescription('Owner: restrict one member and persist the case across rejoins.')
      .addUserOption(o=>o.setName('user').setDescription('Server member to quarantine.').setRequired(true))
      .addBooleanOption(o=>o.setName('confirm').setDescription('Approve removing access roles and applying quarantine.').setRequired(true)))
    .addSubcommand(s=>s.setName('quarantine-release').setDescription('Owner: release a reviewed case; old verification challenges stay invalid.')
      .addUserOption(o=>o.setName('user').setDescription('Quarantined member.').setRequired(true))
      .addBooleanOption(o=>o.setName('confirm').setDescription('Approve releasing this quarantine case.').setRequired(true))
      .addBooleanOption(o=>o.setName('restore_roles').setDescription('Explicitly restore unchanged ordinary roles from the same membership. Defaultfalse.')))
    .addSubcommand(s=>s.setName('quarantine-status').setDescription('View quarantine configuration and recent active cases.')
      .addUserOption(o=>o.setName('user').setDescription('Optional specific member.')))
];

async function init(guild, actorId) {
  const existing = await guildConfig(guild.id);
  if (existing) return 'Already initialized. Use **/security status**, then **/security protect** if needed.';
  const me = await guild.members.fetchMe();
  if (!me.permissions.has(PermissionFlagsBits.ManageRoles) || !me.permissions.has(PermissionFlagsBits.ManageChannels)) {
    return 'The bot requires **Manage Roles** and **Manage Channels** before setup.';
  }
  // Keep a failed partial setup from leaving unmanaged roles and a public channel behind.
  const created = {roles:[],channel:null};
  try {
    const unverified = await guild.roles.create({
      name:'Unverified',permissions:[],mentionable:false,
      reason:`Spectrum Security security setup by ${actorId}`
    });
    created.roles.push(unverified);
    const verified = await guild.roles.create({
      name:'Verified',permissions:[],mentionable:false,
      reason:`Spectrum Security security setup by ${actorId}`
    });
    created.roles.push(verified);
    const channel = await guild.channels.create({
      name:'verify-here',type:ChannelType.GuildText,
      topic:'Use the Verify my account button to complete the Join Gate.',
      permissionOverwrites:[
        {id:guild.id,allow:[PermissionFlagsBits.ViewChannel,PermissionFlagsBits.ReadMessageHistory],
         deny:[PermissionFlagsBits.SendMessages,PermissionFlagsBits.AddReactions,
               PermissionFlagsBits.CreatePublicThreads,PermissionFlagsBits.CreatePrivateThreads]},
        {id:me.id,allow:[PermissionFlagsBits.ViewChannel,PermissionFlagsBits.SendMessages,
                         PermissionFlagsBits.ReadMessageHistory,PermissionFlagsBits.AttachFiles]}
      ],reason:`Spectrum Security security setup by ${actorId}`
    });
    created.channel=channel;
    await channel.send(verificationPanel());
    await getPool().execute(`INSERT INTO guild_security
      (guild_id,enabled,unverified_role_id,verified_role_id,verification_channel_id)
      VALUES (?,FALSE,?,?,?)`,[guild.id,unverified.id,verified.id,channel.id]);
    invalidateGuild(guild.id);
    await auditEvent(guild.id,actorId,'gate_initialized',{channelId:channel.id})
      .catch(()=>{}); // Auditing must not roll back a completed Discord setup.
    return `Created <@&${unverified.id}>, <@&${verified.id}>, and <#${channel.id}>.\n`+
      '**Gate remains DISABLED** until you run **/security protect confirm:true**. This command changes channel overwrites; review its effects first.';
  } catch(error) {
    if (created.channel) await created.channel.delete('Rollback failed Spectrum Security initialization').catch(()=>{});
    for (const role of created.roles.reverse()) await role.delete('Rollback failed Spectrum Security initialization').catch(()=>{});
    throw error;
  }
}

async function protect(guild,actorId,confirm) {
  if (!confirm) return 'No changes made. This command edits channel permission overwrites.';
  const config = await guildConfig(guild.id);
  if (!config) return 'Run **/security init** first.';
  const me = await guild.members.fetchMe();
  if (!me.permissions.has(PermissionFlagsBits.ManageChannels)) return 'Bot needs Manage Channels.';
  const role = await guild.roles.fetch(config.unverified_role_id);
  if (!role?.editable) return 'Unverified role must be lower than the bot highest role.';
  const roles=await guild.roles.fetch();
  validateGateRoles(guild,roles.get(config.unverified_role_id),roles.get(config.verified_role_id));
  const outcome = await protectExistingChannels(guild,config);
  if (outcome.errors.length) {
    return `Partial setup; **gate stays ${config.enabled?'ENABLED':'DISABLED'}**. `+
      `Protected ${outcome.protected}, inherited ${outcome.inherited}, already ${outcome.already}. `+
      `Failed: ${outcome.errors.slice(0,6).join(' | ')}`;
  }
  await enableGate(guild.id,actorId);
  return `✅ Gate enabled. Protected ${outcome.protected} channels; inherited ${outcome.inherited}; already protected ${outcome.already}.\n`+
    'IMPORTANT: This compatible-mode gate blocks users once the Unverified role is applied. It cannot eliminate the short period between joining and role assignment. For sensitive channels use strict verified-only access and Discord Rules Screening.';
}

async function status(guild) {
  const config = await guildConfig(guild.id);
  if (!config) return 'No setup found. Run **/security init**.';
  const audit = await auditProtection(guild,config);
  const raid = await getRaidState(guild.id);
  return `**Spectrum Security Status**\n`+
    `Enabled: **${config.enabled?'YES':'NO'}**\n`+
    `Unverified: <@&${config.unverified_role_id}> | Verified: <@&${config.verified_role_id}>\n`+
    `Verification channel: <#${config.verification_channel_id}>\n`+
    `Account age: ${config.min_account_age_days} day(s) | Link expires: ${config.captcha_timeout_seconds}s | Attempts: ${config.captcha_max_attempts}\n`+
    `Channel audit: ${audit.inspected-audit.unprotected.length}/${audit.inspected} protected\n`+
    `Join-flood detection: **${config.raid_enabled?'ON':'OFF'}** | Raid state: **${isActiveRaid(raid)?raid.status:'normal'}**\n`+
    `Message-rate monitoring: **${Number(config.enabled)===1&&Number(config.spam_enabled)===1?'ON':'OFF'}** `+
      `(gate ${Number(config.enabled)===1?'ON':'OFF'}, spam setting ${Number(config.spam_enabled)===1?'ON':'OFF'}; action ${config.spam_action})\n`+
    `**Findings:**\n${audit.findings.slice(0,7).map(x=>'• '+x).join('\n')}`.slice(0,1900);
}

async function panel(guild) {
  const config = await guildConfig(guild.id);
  if (!config) return 'Run **/security init** first.';
  const channel = await guild.channels.fetch(config.verification_channel_id);
  if (!channel?.isTextBased?.() || !channel.send) return 'Verification channel was deleted or is not text-based.';
  await channel.send(verificationPanel());
  return `Posted a new verification button in <#${channel.id}>.`;
}

async function settings(interaction) {
  const config = await guildConfig(interaction.guildId);
  if (!config) return 'Run **/security init** first.';
  const minDays = interaction.options.getInteger('min_age_days');
  const timeout = interaction.options.getInteger('captcha_timeout');
  const attempts = interaction.options.getInteger('max_attempts');
  if (minDays === null && timeout === null && attempts === null) return 'Provide at least one setting.';
  await getPool().execute(`UPDATE guild_security SET min_account_age_days=COALESCE(?,min_account_age_days),
    captcha_timeout_seconds=COALESCE(?,captcha_timeout_seconds),
    captcha_max_attempts=COALESCE(?,captcha_max_attempts),updated_at=now() WHERE guild_id=?`,
    [minDays,timeout,attempts,interaction.guildId]);
  invalidateGuild(interaction.guildId);
  await auditEvent(interaction.guildId,interaction.user.id,'settings_changed',{
    minDays,timeout,attempts
  });
  return '✅ Security settings updated. Use **/security status** to review.';
}

async function disable(guild, actorId, confirmed) {
  if (!confirmed) return 'No changes made.';
  await getPool().execute('UPDATE guild_security SET enabled=FALSE,updated_at=now() WHERE guild_id=?',[guild.id]);
  invalidateGuild(guild.id);
  await auditEvent(guild.id,actorId,'gate_disabled');
  return 'Gate enforcement paused. **Existing Unverified roles and channel overwrites are retained.** No automatic permission restoration is performed.';
}


async function raidStatus(guild) {
  const conf=await guildConfig(guild.id);
  if(!conf) return 'Run **/security init** first.';
  const state=await getRaidState(guild.id);
  const active=isActiveRaid(state);
  return `**Spectrum Security Raid Protection**\nState: **${active?state.status:'normal'}**`+
    `${active?`\nReason: ${state.reason}\nExpires: <t:${Math.floor(Number(state.expires_ms)/1000)}:R>\nOwned invite pause: ${state.pause_owned?'Yes':'No'}`:''}`+
    `\nAutomatic detection: ${conf.raid_enabled?'ON':'OFF'} | Mode: ${conf.raid_mode}`+
    `\nTotal joins: ${conf.raid_join_threshold}/${conf.raid_window_seconds}s | New accounts: ${conf.raid_young_threshold}/${conf.raid_window_seconds}s`+
    `\nNew account definition: under ${conf.raid_young_age_days} days | Duration: ${conf.raid_duration_seconds}s`+
    `\nAlerts: ${conf.alert_channel_id?`<#${conf.alert_channel_id}>`:'Database only'}`;
}
async function raidConfig(interaction) {
  const conf=await guildConfig(interaction.guildId);
  if(!conf) return 'Run **/security init** first.';
  const enabled=interaction.options.getBoolean('enabled');
  const mode=interaction.options.getString('mode');
  const joins=interaction.options.getInteger('join_threshold');
  const young=interaction.options.getInteger('young_threshold');
  const window=interaction.options.getInteger('window');
  const duration=interaction.options.getInteger('duration');
  if([enabled,mode,joins,young,window,duration].every(v=>v===null)) return 'Provide at least one setting.';
  await getPool().execute(`UPDATE guild_security SET raid_enabled=COALESCE(?,raid_enabled),
    raid_mode=COALESCE(?,raid_mode),
    raid_join_threshold=COALESCE(?,raid_join_threshold),raid_young_threshold=COALESCE(?,raid_young_threshold),
    raid_window_seconds=COALESCE(?,raid_window_seconds),raid_duration_seconds=COALESCE(?,raid_duration_seconds)
    WHERE guild_id=?`,[enabled,mode,joins,young,window,duration,interaction.guildId]);
  invalidateGuild(interaction.guildId);
  await auditEvent(interaction.guildId,interaction.user.id,'raid_config_changed',{enabled,mode,joins,young,window,duration});
  return '✅ Updated raid protection settings. Run **/security raid-status** to review.';
}
async function lockdown(interaction,db) {
  const conf=await guildConfig(interaction.guildId);
  if(!conf) return 'Run **/security init** first.';
  if(!interaction.options.getBoolean('confirm')) return 'No change made.';
  const action=interaction.options.getString('action');
  if(action==='start') {
    const result=await activateRaid(interaction.guild,{reason:'manual_owner',actorId:interaction.user.id,durationSeconds:conf.raid_duration_seconds,db});
    return `Result: **${result.kind}**. ${result.message||'Raid state already active.'}`;
  }
  const result=await stopRaid(interaction.guild,{actorId:interaction.user.id,db});
  return result.message;
}
export async function spamConfig(interaction,services={}) {
  const enabled=interaction.options.getBoolean('enabled')??null;
  const deleteMessages=interaction.options.getBoolean('delete_messages')??null;
  const threshold=interaction.options.getInteger('threshold')??null;
  const window=interaction.options.getInteger('window')??null;
  const scoreThreshold=interaction.options.getInteger('score_threshold')??null;
  const scoreWindow=interaction.options.getInteger('score_window')??null;
  const action=interaction.options.getString('action')??null;
  if(enabled!==null&&typeof enabled!=='boolean')return 'Spam enabled must be true or false.';
  if(deleteMessages!==null&&typeof deleteMessages!=='boolean')return 'Spam deletion must be true or false.';
  if(threshold!==null&&(!Number.isSafeInteger(threshold)||threshold<5||threshold>100))
    return 'Spam threshold must be an integer from 5 to 100 messages.';
  if(window!==null&&(!Number.isSafeInteger(window)||window<3||window>60))
    return 'Spam window must be an integer from 3 to 60 seconds.';
  if(scoreThreshold!==null&&(!Number.isSafeInteger(scoreThreshold)||scoreThreshold<60||scoreThreshold>600))
    return 'Spam score threshold must be an integer from 60 to 600 points.';
  if(scoreWindow!==null&&(!Number.isSafeInteger(scoreWindow)||scoreWindow<10||scoreWindow>120))
    return 'Spam score window must be an integer from 10 to 120 seconds.';
  if(action!==null&&!['log','timeout','ban'].includes(action))return 'Choose a spam action: log, timeout, or ban.';
  const conf=await (services.guildConfig||guildConfig)(interaction.guildId);
  if(!conf) return 'Run **/security init** first.';
  const describe=current=>{
    const gate=Number(current.enabled)===1,monitor=Number(current.spam_enabled)===1;
    const cleanup=Number(current.spam_delete_messages??1)===1;
    const inactive=[!gate?'join gate disabled':null,!monitor?'spam monitoring disabled':null].filter(Boolean);
    return `Spam monitoring: **${gate&&monitor?'ACTIVE':'INACTIVE'}**${inactive.length?` (${inactive.join('; ')})`:''}. `+
      `Gate: ${gate?'ON':'OFF'} | Spam setting: ${monitor?'ON':'OFF'}\n`+
      `Threshold: ${current.spam_threshold} messages in ${current.spam_window_seconds}s | Spam action: **${current.spam_action}**.\n`+
      `Spam ban score: **${current.spam_score_threshold??100}** | Score decay: **${current.spam_score_window_seconds??60}s**. `+
      'Each disjoint qualifying burst adds up to 60 points; its contribution decays linearly to zero.\n'+
      `Delete scored spam: **${cleanup?'ON':'OFF'}**${cleanup&&!(gate&&monitor)?' (inactive while monitoring is disabled)':''}. `+
      (cleanup?'Only messages in the scored evidence are removed; cleanup requires **Manage Messages**, **View Channel**, and **Read Message History**. '+
        'Cleanup is independent of the member action: log can still delete scored spam. Unrelated history is preserved.\n':
        'No spam cleanup is requested; log only records evidence and member actions do not purge messages.\n')+
      (current.spam_action==='ban'?'A spam ban requires the configured score; the default 100 usually requires two recent disjoint bursts. '+
        'Spam bans require **Ban Members** and Spectrum Security above the target in the role hierarchy; bans preserve message history, while separate cleanup can remove scored spam.\n':
        current.spam_action==='timeout'?'Spam timeouts require **Moderate Members** and an eligible target below Spectrum Security.\n':'')+
      'This selects the spam response only. Anti-nuke mode, ban_bots, and ban_users remain separately configured.';
  };
  if([enabled,deleteMessages,threshold,window,scoreThreshold,scoreWindow,action].every(v=>v===null))return describe(conf);
  const [changed]=await (services.db||getPool()).execute(`UPDATE guild_security SET spam_enabled=COALESCE(?,spam_enabled),
    spam_threshold=COALESCE(?,spam_threshold),spam_window_seconds=COALESCE(?,spam_window_seconds),
    spam_action=COALESCE(?,spam_action),spam_score_threshold=COALESCE(?,spam_score_threshold),
    spam_score_window_seconds=COALESCE(?,spam_score_window_seconds),spam_delete_messages=COALESCE(?,spam_delete_messages) WHERE guild_id=?`,
    [enabled,threshold,window,action,scoreThreshold,scoreWindow,deleteMessages,interaction.guildId]);
  if(changed.affectedRows!==1)throw new Error('Spam settings could not be confirmed. Refresh the server configuration and retry.');
  (services.invalidateGuild||invalidateGuild)(interaction.guildId);
  await (services.auditEvent||auditEvent)(interaction.guildId,interaction.user.id,'spam_config_changed',
    {enabled,threshold,window,action,scoreThreshold,scoreWindow,deleteMessages});
  const next={...conf,spam_enabled:enabled===null?conf.spam_enabled:enabled?1:0,
    spam_threshold:threshold??conf.spam_threshold,spam_window_seconds:window??conf.spam_window_seconds,spam_action:action??conf.spam_action,
    spam_score_threshold:scoreThreshold??conf.spam_score_threshold??100,
    spam_score_window_seconds:scoreWindow??conf.spam_score_window_seconds??60,
    spam_delete_messages:deleteMessages===null?conf.spam_delete_messages??1:deleteMessages?1:0};
  return `✅ Spam settings updated.\n${describe(next)}`;
}
async function alerts(interaction) {
  const conf=await guildConfig(interaction.guildId);
  if(!conf) return 'Run **/security init** first.';
  const off=interaction.options.getBoolean('off');
  const channel=interaction.options.getChannel('channel');
  if(!off&&!channel) return 'Select a private staff text channel, or set off:true.';
  if(channel && !off) {
    if(channel.type!==ChannelType.GuildText) return 'Only a standard private text channel is supported.';
    if(channel.permissionsFor(interaction.guild.roles.everyone)?.has(PermissionFlagsBits.ViewChannel)) return 'Choose a staff-only channel hidden from @everyone.';
    const me=await interaction.guild.members.fetchMe();
    if(!channel.permissionsFor(me)?.has(PermissionFlagsBits.SendMessages)) return 'Bot cannot send messages in this channel.';
  }
  await getPool().execute('UPDATE guild_security SET alert_channel_id=? WHERE guild_id=?',[off?null:channel.id,interaction.guildId]);
  invalidateGuild(interaction.guildId);
  await ensureDefense(interaction.guildId);
  const defense=await defenseConfig(interaction.guildId);
  await savePolicy(interaction.guildId,{...defense.policy,alertChannelId:off?null:channel.id},getPool());
  if(off) await clearAlertRoutes(interaction.guildId);
  else await addAlertRoute(interaction.guildId,'all',channel.id);
  await auditEvent(interaction.guildId,interaction.user.id,'alert_channel_changed',{enabled:!off});
  return off?'Spectrum Security notification routes disabled; database audit events continue. Native AutoMod alerts are managed separately.':`Security alerts configured in <#${channel.id}>.`;
}

async function checkPrivateAlertChannel(guild,channel) {
  if(!channel || channel.guildId!==guild.id || channel.type!==ChannelType.GuildText)
    return 'Choose a standard text channel in this server.';
  const everyone=channel.permissionsFor(guild.roles.everyone);
  if(!everyone || everyone.has(PermissionFlagsBits.ViewChannel))
    return 'This channel is visible to @everyone. Use a private staff-only channel.';
  const me=await guild.members.fetchMe();
  const permissions=channel.permissionsFor(me);
  if(!permissions?.has(PermissionFlagsBits.ViewChannel) || !permissions.has(PermissionFlagsBits.SendMessages))
    return 'Give the bot View Channel and Send Messages permissions in this channel.';
  return null;
}
async function alertAdd(interaction,category,channel) {
  if(!await guildConfig(interaction.guildId)) return 'Run **/security init** first.';
  const error=await checkPrivateAlertChannel(interaction.guild,channel);
  if(error) return error;
  const result=await addAlertRoute(interaction.guildId,category,channel.id);
  if(result==='added') {
    await auditEvent(interaction.guildId,interaction.user.id,'alert_route_added',{category,channelId:channel.id}).catch(()=>{});
    return `✅ Added <#${channel.id}> for **${category}** alerts. Use /security alert-test to verify delivery.`;
  }
  const messages={exists:'That category/channel pair is already configured.',
    guild_limit:'Maximum 12 alert routes per server reached.',
    category_limit:'Maximum 5 channels per category reached.',
    uninitialized:'Run /security init first.'};
  return messages[result]||'Could not add this alert route.';
}
async function alertRemove(interaction) {
  if(!await guildConfig(interaction.guildId)) return 'Run **/security init** first.';
  const category=interaction.options.getString('category',true);
  const channel=interaction.options.getChannel('channel',true);
  const removed=await removeAlertRoute(interaction.guildId,category,channel.id);
  if(removed) {
    await getPool().execute('UPDATE guild_security SET alert_channel_id=NULL WHERE guild_id=? AND alert_channel_id=?',[interaction.guildId,channel.id]);
    invalidateGuild(interaction.guildId);
    const config=await defenseConfig(interaction.guildId);
    if(config?.policy.alertChannelId===channel.id) await savePolicy(interaction.guildId,{...config.policy,alertChannelId:null},getPool());
  }
  if(removed) await auditEvent(interaction.guildId,interaction.user.id,'alert_route_removed',{category,channelId:channel.id}).catch(()=>{});
  return removed?`✅ Removed <#${channel.id}> from **${category}** alerts.`:'No matching alert route found.';
}
async function alertList(guild) {
  const routes=await listAlertRoutes(guild.id,{refresh:true});
  if(!routes.length) return 'No Discord alert channels configured. Security events are still recorded in MariaDB. Use **/security alert-add**.';
  return '**Spectrum Security Alert Routes**\n'+ALERT_CATEGORIES.map(category=>{
    const channels=routes.filter(route=>route.category===category);
    return channels.length?`**${category}:** ${channels.map(x=>`<#${x.channel_id}>`).join(', ')}`:null;
  }).filter(Boolean).join('\n')+'\n\n**all** receives every event category. Each channel receives a given alert only once.';
}
async function alertTest(interaction) {
  const category=interaction.options.getString('category',true);
  const result=await sendSecurityAlert(interaction.guild,category,
    `🧪 **Spectrum Security alert test** (${category}) — requested by <@${interaction.user.id}>. This is a test, not a real incident.`);
  return result.queued?'Test queued for private destinations. Check the destination and terminal for delivery results.':'Alert queue is saturated; check the terminal and retry later.';
}
async function setupLogs(interaction) {
  if(!interaction.options.getBoolean('confirm')) return 'No log channels created.';
  const result=await autoCreateLogChannels(interaction.guild,interaction.user.id);
  const saved=await getManagedLogChannels(interaction.guildId);
  const nuke=saved.find(row=>row.category==='antinuke');
  await withGuildLock(interaction.guildId,async db=>{
    await ensureDefense(interaction.guildId,db);
    const config=await defenseConfig(interaction.guildId,db);
    if(!config.policy.alertChannelId&&nuke)await savePolicy(interaction.guildId,{...config.policy,alertChannelId:nuke.channel_id},db);
  });
  return `**Spectrum Security log-channel setup**\nCreated: ${result.created.length}; reused: ${result.reused.length}. `+
    (result.errors.length?`\nIssues: ${result.errors.slice(0,5).join(' | ')}`:'\n✅ All managed channels have private access and routing.')+
    '\nUse **/security logs-status** to see them and **/security alert-test** to test routing.';
}
async function logsStatus(guild) {
  const rows=await getManagedLogChannels(guild.id);
  return rows.length?'**Spectrum Security private log channels**\n'+rows.map(row=>
    `**${row.category}** — <#${row.channel_id}>`).join('\n'):
    'No managed log channels. Use **/security logs-setup confirm:true**.';
}

export async function chooseVerifiedRole(interaction,db) {
  if(!interaction.options.getBoolean('confirm')) return 'No changes made.';
  const fresh=await interaction.guild.fetch();
  if(fresh.ownerId!==interaction.user.id) return 'Only the current server owner can choose the verification role.';
  const [[config]]=await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[fresh.id]);
  if(!config) return 'Run /security init first.';
  const selected=interaction.options.getRole('role'),roles=await fresh.roles.fetch();
  const role=roles.get(selected.id),me=await fresh.members.fetchMe({force:true});
  assertVerifiedRole(fresh,role);
  if(role.id===config.unverified_role_id||role.id===config.quarantine_role_id||
      role.comparePositionTo(me.roles.highest)>=0) return 'Choose a distinct ordinary-access role below the bot.';
  validateGateRoles(fresh,roles.get(config.unverified_role_id),role,{quarantineRoleId:config.quarantine_role_id});
  await assertSafeChannelRoleOverwrites(fresh,[config.unverified_role_id,role.id,config.quarantine_role_id].filter(Boolean));
  await db.beginTransaction();
  try {
    await db.execute('UPDATE guild_security SET verified_role_id=?,updated_at=NOW() WHERE guild_id=?',[role.id,fresh.id]);
    await db.execute('INSERT INTO security_events (guild_id,actor_id,event_type,details) VALUES (?,?,?,?)',
      [fresh.id,interaction.user.id,'verification_role_changed',JSON.stringify({oldRoleId:config.verified_role_id,newRoleId:role.id})]);
    await db.commit();
  } catch(error) {await db.rollback();throw error;}
  invalidateGuild(fresh.id);
  return `Future successful verifications will grant <@&${role.id}>. Existing members keep their current roles; no mass role migration was performed.`;
}
async function quarantineStatus(interaction,db) {
  const [[config]]=await db.execute('SELECT quarantine_role_id,quarantine_channel_id,quarantine_enabled FROM guild_security WHERE guild_id=?',[interaction.guildId]);
  if(!config) return 'Run /security init first.';
  const user=interaction.options.getUser('user');
  const [rows]=user ? await db.execute(`SELECT user_id,status,case_id,source FROM quarantined_members WHERE guild_id=? AND user_id=?`,[interaction.guildId,user.id]):
    await db.execute(`SELECT user_id,status,case_id,source FROM quarantined_members WHERE guild_id=? AND status<>'released' ORDER BY updated_ms DESC LIMIT 10`,[interaction.guildId]);
  return `**Quarantine**\nConfigured: ${Boolean(config.quarantine_enabled)} | Role: ${config.quarantine_role_id||'not configured'} | Information channel: ${config.quarantine_channel_id||'not configured'}\n`+
    (rows.length?rows.map(row=>`${row.user_id} · ${row.status} · ${row.case_id} · ${row.source}`).join('\n'):'No matching active cases.');
}
const quarantineOutcome=result=>String(redactSecrets(typeof result==='string'?result:
  `${result?.message||'Quarantine operation recorded.'}\nStatus: ${result?.enabled!==undefined?(result.enabled?'configured':'degraded'):result?.status||result?.kind||'review'}${result?.caseId?' | Case: '+result.caseId:''}\n`+
  (result?.roleId?`Role: ${result.roleId} | Information channel: ${result.channelId}\n`:'')+
  (result?.errors?.length?`Review: ${result.errors.slice(0,5).join(' | ')}`:'')));

export async function handleSecurityCommand(interaction,services={},shortcut=null) {
  if (!interaction.isChatInputCommand() || (!shortcut && interaction.commandName !== 'security')) return false;
  await interaction.deferReply({flags:MessageFlags.Ephemeral});
  if (!interaction.guild) {
    return interaction.editReply('Only server managers may use this command.');
  }
  try {
  const subcommand = shortcut ?? interaction.options.getSubcommand();
  if(subcommand==='whoami') {
    const fresh=await (services.fetchGuildIdentity||fetchGuildIdentity)(interaction);
    return interaction.editReply({content:`Server ID: ${fresh.id}\nDiscord owner ID: ${fresh.ownerId}\nYour user ID: ${interaction.user.id}\nOwner verified: ${fresh.ownerId===interaction.user.id?'YES':'NO'}`,
      allowedMentions:{parse:[]}});
  }
  const readOnly=['status','raid-status','alert-list','logs-status','quarantine-status'].includes(subcommand);
  if(subcommand==='panic') {
    const output=await panicMode(interaction,interaction.options.getString('action'),interaction.options.getBoolean('confirm'));
    return interaction.editReply({content:output.slice(0,1950),allowedMentions:{parse:[]}});
  }
  if(!readOnly||!interaction.memberPermissions?.has(PermissionFlagsBits.ManageGuild))
    await (services.requireGuildOwner||requireGuildOwner)(interaction);
  if(subcommand==='logs-setup') {
    // Channel creation has its own durable short-lock phases. Keeping the
    // outer defense lock during setup would block the helper and urgent bans.
    await (services.requireGuildOwner||requireGuildOwner)(interaction);
    const output=await setupLogs(interaction);
    return interaction.editReply({content:output.slice(0,1950),allowedMentions:{parse:[]}});
  }
  if(subcommand==='quarantine-setup') {
    if(!interaction.options.getBoolean('confirm')) return interaction.editReply('No changes made.');
    // Setup uses short locks between channels so urgent audit work can proceed.
    let output;
    try {output=quarantineOutcome(await setupQuarantine(interaction.guild,interaction.user.id));}
    catch(error) {output=`Quarantine setup requires review: ${String(redactSecrets(error.message)).slice(0,500)}`;}
    return interaction.editReply({content:output.slice(0,1950),allowedMentions:{parse:[]}});
  }
  return await (services.withGuildLock||withGuildLock)(interaction.guildId,async db=>{
  if(!readOnly)await (services.requireGuildOwner||requireGuildOwner)(interaction);
  invalidateGuild(interaction.guildId);
  let output;
  switch (subcommand) {
    case 'init': output = await init(interaction.guild,interaction.user.id); break;
    case 'protect': output = await protect(interaction.guild,interaction.user.id,interaction.options.getBoolean('confirm')); break;
    case 'status': output = await status(interaction.guild); break;
    case 'panel': output = await panel(interaction.guild); break;
    case 'settings': output = await settings(interaction); break;
    case 'disable': output = await disable(interaction.guild,interaction.user.id,interaction.options.getBoolean('confirm')); break;
    case 'raid-status': output = await raidStatus(interaction.guild); break;
    case 'raid-config': output = await raidConfig(interaction); break;
    case 'lockdown': output = await lockdown(interaction,db); break;
    case 'spam-config': output = await spamConfig(interaction); break;
    case 'alerts': output = await alerts(interaction); break;
    case 'alert-add': output = await alertAdd(interaction,interaction.options.getString('category',true),interaction.options.getChannel('channel',true)); break;
    case 'alert-remove': output = await alertRemove(interaction); break;
    case 'alert-list': output = await alertList(interaction.guild); break;
    case 'alert-test': output = await alertTest(interaction); break;
    case 'logs-setup': output = await setupLogs(interaction); break;
    case 'logs-status': output = await logsStatus(interaction.guild); break;
    case 'verified-role':
      try {output = await chooseVerifiedRole(interaction,db);}
      catch(error) {output=`Verification role configuration requires review: ${String(redactSecrets(error.message)).slice(0,500)}`;}
      break;
    case 'quarantine-status': output = await quarantineStatus(interaction,db); break;
    case 'quarantine': {
      if(!interaction.options.getBoolean('confirm')) {output='No changes made.';break;}
      const fresh=await interaction.guild.fetch();
      if(fresh.ownerId!==interaction.user.id) {output='Only the current server owner can quarantine members.';break;}
      output=quarantineOutcome(await quarantineMember(fresh,interaction.options.getUser('user').id,{actorId:interaction.user.id,source:'owner',db}));break;
    }
    case 'quarantine-release': {
      if(!interaction.options.getBoolean('confirm')) {output='No changes made.';break;}
      const fresh=await interaction.guild.fetch();
      if(fresh.ownerId!==interaction.user.id) {output='Only the current server owner can release members.';break;}
      output=quarantineOutcome(await releaseQuarantine(fresh,interaction.options.getUser('user').id,
        {actorId:interaction.user.id,restoreRoles:interaction.options.getBoolean('restore_roles')??(shortcut==='quarantine-release'),db}));break;
    }
    default: output = 'Unknown subcommand.';
  }
  return interaction.editReply({content:output.slice(0,1950),allowedMentions:{parse:[]}});
  },{priority:50});
  } catch(error) {
    return interaction.editReply({content:`Security command stopped: ${String(redactSecrets(String(error.message))).slice(0,700)}`,allowedMentions:{parse:[]}});
  }
}
