import { SlashCommandBuilder, MessageFlags, PermissionFlagsBits, ChannelType } from 'discord.js';
import { auditEvent, getPool, guildConfig } from '../db.js';
import { loadConfig } from '../config.js';
import { listSnapshots } from '../recovery/store.js';
import { withGuildLock } from '../defense-lock.js';
import { ensureDefense, defenseConfig, savePolicy, recentIncidents, incidentActions, resolveIncident, releaseHold, jsonValue } from '../defense-store.js';
import { restoreAction } from './defense.js';
import { validateGateRoles } from './verification.js';
import { redactSecrets } from '../core/secrets.js';
import {requireGuildOwner} from './owner-auth.js';
import {inspectAttackerBan} from './ban-diagnostics.js';
import {verificationEnabled} from '../feature-flags.js';
import {MAX_TRUSTED_ACTORS,validatePolicy} from '../core/defense-policy.js';
import {collectHardeningSnapshot,evaluateHardening,formatHardeningReport} from '../security/hardening.js';
import {buildSetupChecklist,formatSetupChecklist} from '../security/setup-checklist.js';
import {matchName,normalizePattern,MAX_NAME_PATTERNS} from '../core/name-filter.js';

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
export async function requireDefenseOwner(interaction) {
  return requireGuildOwner(interaction);
}
export function enforcementPermissionProblem(me,policy) {
  if(!me?.permissions?.has([PermissionFlagsBits.ViewAuditLog,PermissionFlagsBits.ManageRoles]))return 'Bot needs View Audit Log and Manage Roles.';
  if((policy.banAttackingBots||policy.banUserAttackers)&&!me.permissions.has(PermissionFlagsBits.BanMembers))
    return 'Bot needs Ban Members for confirmed attacker bans. Grant it, or explicitly set ban_bots:false and ban_users:false in /defense settings before enabling roles-only enforcement.';
  return null;
}
/** Pure planning for /defense trust. Returns the reply and, only when the list must
 * change, the complete replacement list. Persisting and auditing stay with the caller. */
export function planTrustChange({policy,action,userId=null,botId=null,ownerId=null}) {
  const trusted=[...policy.trustedActorIds];
  const threshold=Math.max(policy.trustedNukeScore,policy.nukeScore);
  if(action==='list') {
    return {message:trusted.length
      ? `**Trusted accounts** (${trusted.length}/${MAX_TRUSTED_ACTORS}) — raised actor threshold ${threshold}\n`+trusted.map(id=>`<@${id}> (${id})`).join('\n')
      : `No trusted accounts. Add a bot or member you control with /defense trust action:add. Without one, ${policy.nukeScore} actor points trigger a response for any account.`,trusted:null};
  }
  if(action!=='add'&&action!=='remove')return {message:'Unknown trust action.',trusted:null};
  if(typeof userId!=='string'||!/^[1-9]\d{16,19}$/.test(userId))return {message:'Choose the account with the user option.',trusted:null};
  if(userId===botId)return {message:'Spectrum Security cannot trust its own identity: its actions must stay detectable.',trusted:null};
  if(userId===ownerId)return {message:'The server owner is never contained or banned by Spectrum Security; no entry is needed.',trusted:null};
  const present=trusted.includes(userId);
  if(action==='add') {
    if(present)return {message:'That account is already trusted.',trusted:null};
    if(trusted.length>=MAX_TRUSTED_ACTORS)return {message:`The trusted list is full (${MAX_TRUSTED_ACTORS}). Remove an account first.`,trusted:null};
    return {trusted:[...trusted,userId],message:`Trusted <@${userId}>. Its actor threshold is now ${threshold} instead of ${policy.nukeScore}, and its actions no longer count toward the guild-wide burst. `+
      'Trust only accounts you control: a compromised trusted account is a larger blind spot, though it is still acted on above the raised threshold.'};
  }
  if(!present)return {message:'That account is not on the trusted list.',trusted:null};
  return {trusted:trusted.filter(id=>id!==userId),message:`Removed <@${userId}> from the trusted list. The normal actor threshold applies again.`};
}
/** Raid holds need the join gate, so enforce mode requires a valid one, unless this
 * deployment runs without verification (VERIFICATION_ENABLED=false). */
export async function gateEnforcementProblem(interaction,db,env=process.env) {
  if(!verificationEnabled(env))return null;
  const [[gate]] = await db.execute('SELECT * FROM guild_security WHERE guild_id=?',[interaction.guildId]);
  if (!gate?.enabled) return 'Enable the join gate with /security protect first; raid holds require the gate. To run anti-nuke without verification, deploy with VERIFICATION_ENABLED=false.';
  const roles = await interaction.guild.roles.fetch();
  validateGateRoles(interaction.guild,roles.get(gate.unverified_role_id),roles.get(gate.verified_role_id));
  return null;
}
/** Pure planning for /defense namefilter. Returns the reply and, only when the stored
 * filter must change, the complete replacement filter plus a small audit detail. */
export function planNameFilterChange({filter,action,mode=null,kind=null,pattern=null}) {
  const none=message=>({message,filter:null,detail:null});
  const total=filter.strict.length+filter.wildcard.length;
  if(action==='list') {
    const show=items=>items.length?items.map(item=>`\`${item}\``).join(', '):'none';
    return none(`**Username filter:** ${filter.mode}\n**Strict** (whole words): ${show(filter.strict)}\n**Wildcard** (anywhere in the name): ${show(filter.wildcard)}\n${total}/${MAX_NAME_PATTERNS} patterns.`);
  }
  if(action==='test') {
    if(typeof pattern!=='string'||!pattern)return none('Enter the name to test in the pattern option.');
    const hit=matchName({mode:'alert',strict:filter.strict,wildcard:filter.wildcard},{name:pattern});
    if(!hit)return none('No match. This name would not be flagged.');
    const effect=filter.mode==='off'?'but the filter is off, so nothing would happen':filter.mode==='alert'?'staff would be alerted':'the member would be quarantined if quarantine is configured, otherwise staff would be alerted';
    return none(`Match: the ${hit.kind} pattern \`${hit.pattern}\`. Currently ${effect}.`);
  }
  if(action==='mode') {
    if(!['off','alert','quarantine'].includes(mode))return none('Choose a mode: off, alert or quarantine.');
    if(mode===filter.mode)return none(`The username filter is already ${mode}.`);
    const note=mode==='quarantine'?' Quarantine needs /security quarantine-setup and the join gate record; if it is unavailable the member is only alerted.':'';
    return {message:`Username filter mode is now ${mode}.${note}`,filter:{...filter,mode},detail:{action,mode}};
  }
  if(action==='add'||action==='remove') {
    if(kind!=='strict'&&kind!=='wildcard')return none('Choose the pattern kind: strict or wildcard.');
    let normalized;
    try {normalized=normalizePattern(kind,pattern);}
    catch(error) {return none(`That pattern cannot be used: ${error.message}.`);}
    const list=filter[kind],present=list.includes(normalized);
    if(action==='remove') {
      if(!present)return none('That pattern is not in the filter.');
      return {message:`Removed the ${kind} pattern \`${normalized}\`.`,filter:{...filter,[kind]:list.filter(item=>item!==normalized)},detail:{action,kind,pattern:normalized}};
    }
    if(present)return none('That pattern is already in the filter.');
    if(total>=MAX_NAME_PATTERNS)return none(`The filter is full (${MAX_NAME_PATTERNS} patterns). Remove one first.`);
    const warning=kind==='wildcard'?' Wildcards match inside longer words, so preview real member names with action:test before using quarantine mode.':'';
    return {message:`Added the ${kind} pattern \`${normalized}\` (cleaned form).${warning}`,filter:{...filter,[kind]:[...list,normalized].sort()},detail:{action,kind,pattern:normalized}};
  }
  return none('Unknown username filter action.');
}

const DAY_MS=86_400_000,SETUP_DAYS=7;
const setupCooldown=new Map();
/** Read-only. Runs outside the guild lock like /defense audit, with a short cooldown. */
async function runSetupChecklist(interaction) {
  const now=Date.now();
  for(const [id,until] of setupCooldown)if(until<=now)setupCooldown.delete(id);
  if(setupCooldown.has(interaction.guildId))return 'The setup checklist just ran for this server. Wait a few seconds and run it again.';
  setupCooldown.set(interaction.guildId,now+15_000);
  try {
    const conf=await defenseConfig(interaction.guildId);
    const policy=conf?.policy??validatePolicy({});
    const guild=interaction.guild,db=getPool();
    let hardening=null;
    try {hardening=evaluateHardening(await collectHardeningSnapshot(guild,{memberLimit:0}),policy).summary;}catch {/* reported as a warning step */}
    const config=loadConfig();
    const recovery=config.recoveryEnabled?{enabled:true,snapshots:await listSnapshots(db,guild.id)}:{enabled:false,snapshots:[]};
    const since=now-SETUP_DAYS*DAY_MS;
    const [[count]]=await db.execute('SELECT COUNT(*) AS total FROM defense_incidents WHERE guild_id=? AND created_ms>?',[guild.id,since]);
    const [rows]=await db.execute(`SELECT actor_id,COUNT(*) AS total FROM defense_incidents WHERE guild_id=? AND created_ms>? AND actor_id IS NOT NULL
      GROUP BY actor_id HAVING COUNT(*)>=2 ORDER BY total DESC LIMIT 5`,[guild.id,since]);
    const suspects=[];
    for(const row of rows) {
      let bot=null;
      try {bot=Boolean((await guild.members.fetch(row.actor_id)).user?.bot);} catch {/* member may have left */}
      suspects.push({id:row.actor_id,count:Number(row.total),bot});
    }
    const gate=config.verificationEnabled?await guildConfig(guild.id):null;
    return formatSetupChecklist(buildSetupChecklist({now,policy,verificationEnabled:config.verificationEnabled,gateEnabled:Boolean(gate?.enabled),
      hardening,recovery,incidents:{days:SETUP_DAYS,total:Number(count?.total)||0},suspects}));
  } catch(error) {setupCooldown.delete(interaction.guildId);throw error;}
}
const auditCooldown=new Map();
/** Read-only. Deliberately runs OUTSIDE the guild lock: a large member fetch must never
 * delay audit-log processing. A short per-guild cooldown bounds the Gateway cost. */
async function runHardeningAudit(interaction) {
  const now=Date.now();
  for(const [id,until] of auditCooldown)if(until<=now)auditCooldown.delete(id);
  if(auditCooldown.has(interaction.guildId))return 'A hardening audit just ran for this server. Wait about a minute before running it again.';
  auditCooldown.set(interaction.guildId,now+60_000);
  try {
    const conf=await defenseConfig(interaction.guildId);
    const snapshot=await collectHardeningSnapshot(interaction.guild);
    return formatHardeningReport(evaluateHardening(snapshot,conf?.policy??validatePolicy({})));
  } catch(error) {auditCooldown.delete(interaction.guildId);throw error;}
}
export const defenseCommand = new SlashCommandBuilder().setName('defense').setDescription('Spectrum Security detection, containment, and recovery.')
  .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
  .addSubcommand(s=>s.setName('status').setDescription('View detection policy, verification hold, and permissions.'))
  .addSubcommand(s=>s.setName('mode').setDescription('Owner: set observe or enforce. Existing holds require explicit release.')
    .addStringOption(o=>o.setName('value').setDescription('Observe records findings; enforce also holds grants and removes risky roles.').setRequired(true)
      .addChoices({name:'observe',value:'observe'},{name:'enforce',value:'enforce'}))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Confirm the enforcement mode change.').setRequired(true)))
  .addSubcommand(s=>s.setName('settings').setDescription('Owner: tune rolling-window detection thresholds.')
    .addIntegerOption(o=>o.setName('window_seconds').setDescription('Rolling detection window (5–3600)').setMinValue(5).setMaxValue(3600))
    .addIntegerOption(o=>o.setName('join_threshold').setDescription('Distinct joins required (3–1000)').setMinValue(3).setMaxValue(1000))
    .addNumberOption(o=>o.setName('young_ratio').setDescription('Young account fraction required (0.1–1)').setMinValue(0.1).setMaxValue(1))
    .addIntegerOption(o=>o.setName('young_days').setDescription('Young account age in days (1–365)').setMinValue(1).setMaxValue(365))
    .addIntegerOption(o=>o.setName('actor_score').setDescription('Actor nuke score (2–1000); at least two entries').setMinValue(2).setMaxValue(1000))
    .addIntegerOption(o=>o.setName('guild_score').setDescription('Guild nuke score (2–5000); at least three entries').setMinValue(2).setMaxValue(5000))
    .addIntegerOption(o=>o.setName('trusted_score').setDescription('Score a trusted account must reach before it is treated as an attacker (10–10000)').setMinValue(10).setMaxValue(10000))
    .addBooleanOption(o=>o.setName('ban_bots').setDescription('Ban confirmed attacking bot executors in enforce mode; preserves message history.'))
    .addBooleanOption(o=>o.setName('ban_users').setDescription('Opt in to banning confirmed attacking user accounts, including possible self-bots.')))
  .addSubcommand(s=>s.setName('alerts').setDescription('Owner: choose a private channel for incident and token alerts.')
    .addChannelOption(o=>o.setName('channel').setDescription('Choose a staff-only text channel.').addChannelTypes(ChannelType.GuildText).setRequired(true)))
  .addSubcommand(s=>s.setName('trust').setDescription('Owner: manage accounts you control that get a raised anti-nuke threshold.')
    .addStringOption(o=>o.setName('action').setDescription('List, add or remove a trusted account.').setRequired(true)
      .addChoices({name:'list',value:'list'},{name:'add',value:'add'},{name:'remove',value:'remove'}))
    .addUserOption(o=>o.setName('user').setDescription('Bot or member to add or remove.'))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Confirm adding or removing this trusted account.')))
  .addSubcommand(s=>s.setName('setup').setDescription('Show a guided checklist of what is configured and the next step.'))
  .addSubcommand(s=>s.setName('namefilter').setDescription('Owner: flag or quarantine joining members whose names match patterns.')
    .addStringOption(o=>o.setName('action').setDescription('List, test a name, set the mode, or add/remove a pattern.').setRequired(true)
      .addChoices({name:'list',value:'list'},{name:'test',value:'test'},{name:'mode',value:'mode'},{name:'add',value:'add'},{name:'remove',value:'remove'}))
    .addStringOption(o=>o.setName('mode').setDescription('For action mode: off, alert or quarantine.')
      .addChoices({name:'off',value:'off'},{name:'alert',value:'alert'},{name:'quarantine',value:'quarantine'}))
    .addStringOption(o=>o.setName('kind').setDescription('For add/remove: strict (whole words) or wildcard (anywhere in the name).')
      .addChoices({name:'strict',value:'strict'},{name:'wildcard',value:'wildcard'}))
    .addStringOption(o=>o.setName('pattern').setDescription('Pattern for add/remove, or the name to test.').setMaxLength(64))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Confirm changing the username filter.')))
  .addSubcommand(s=>s.setName('audit').setDescription('Check permissions, role order and 2FA requirements that could block containment.'))
  .addSubcommand(s=>s.setName('incidents').setDescription('View ten incidents, with open incidents first.'))
  .addSubcommand(s=>s.setName('inspect').setDescription('Inspect role-action IDs and states for an incident.')
    .addStringOption(o=>o.setName('id').setDescription('Incident UUID').setRequired(true))
    .addIntegerOption(o=>o.setName('page').setDescription('Action page (10 actions per page)').setMinValue(1).setMaxValue(3)))
  .addSubcommand(s=>s.setName('resolve').setDescription('Owner: mark one incident reviewed; does not restore roles or release the hold.')
    .addStringOption(o=>o.setName('id').setDescription('Incident UUID').setRequired(true)))
  .addSubcommand(s=>s.setName('release').setDescription('Owner: release verification after all enforcement incidents are resolved.')
    .addBooleanOption(o=>o.setName('confirm').setDescription('Resume verification grants, including queued successful challenges.').setRequired(true)))
  .addSubcommand(s=>s.setName('restore').setDescription('Owner: restore one confirmed role removal after resolving its incident.')
    .addStringOption(o=>o.setName('id').setDescription('Action UUID from inspect; verify the member first.').setRequired(true))
    .addBooleanOption(o=>o.setName('confirm').setDescription('I approve restoring the saved privileges to this member.').setRequired(true)));

export async function handleDefenseCommand(interaction,shortcut=null) {
  if (!interaction.isChatInputCommand() || (!shortcut && interaction.commandName !== 'defense')) return false;
  await interaction.deferReply({flags:MessageFlags.Ephemeral});
  if (!interaction.guild) {
    await interaction.editReply('Server managers can view defense; only the actual server owner can change it.'); return true;
  }
  const sub = shortcut ?? interaction.options.getSubcommand();
  const action = ['trust','namefilter'].includes(sub) ? interaction.options.getString('action') : null;
  const readOnly = ['status','incidents','inspect','audit','setup'].includes(sub) ||
    (sub === 'trust' && action === 'list') || (sub === 'namefilter' && ['list','test'].includes(action));
  try {
    if(!readOnly||!interaction.memberPermissions?.has(PermissionFlagsBits.ManageGuild))await requireDefenseOwner(interaction);
    const output = sub === 'audit' ? await runHardeningAudit(interaction) : sub === 'setup' ? await runSetupChecklist(interaction) : await withGuildLock(interaction.guildId,async db=>{
      if(!readOnly)await requireDefenseOwner(interaction);
      await ensureDefense(interaction.guildId,db);
      const conf = await defenseConfig(interaction.guildId,db);
      let message,auditDetails={};
      if (sub === 'status') {
        const me = await interaction.guild.members.fetchMe({force:true});
        message = `**Spectrum Security defense**\nMode: **${conf.policy.mode}** | Verification hold: **${conf.hold?'YES':'NO'}**\n`+
          `View Audit Log: ${me.permissions.has(PermissionFlagsBits.ViewAuditLog)} | Manage Roles: ${me.permissions.has(PermissionFlagsBits.ManageRoles)} | Ban Members: ${me.permissions.has(PermissionFlagsBits.BanMembers)}\n`+
          `Token leak scanner: ${process.env.TOKEN_LEAK_GUARD==='true'?'enabled (requires Message Content intent)':'off'}\n`+
          '```json\n'+JSON.stringify(conf.policy,null,2)+'\n```';
      } else if (sub === 'mode') {
        if (!interaction.options.getBoolean('confirm')) return 'No changes made.';
        const mode = interaction.options.getString('value');
        if (mode === 'enforce') {
          const me = await interaction.guild.members.fetchMe({force:true});
          const permissionProblem=enforcementPermissionProblem(me,conf.policy);if(permissionProblem)return permissionProblem;
          const gateProblem=await gateEnforcementProblem(interaction,db);if(gateProblem)return gateProblem;
          if (!conf.policy.alertChannelId) return 'Choose a private alert channel with /defense alerts first.';
        }
        await savePolicy(interaction.guildId,{...conf.policy,mode},db);
        message = `Mode set to **${mode}**. Existing incidents and verification holds remain; resolve and release them separately.`;
      } else if (sub === 'settings') {
        const mapping = {window_seconds:'windowSeconds',join_threshold:'joinThreshold',young_days:'youngAccountDays',actor_score:'nukeScore',guild_score:'guildNukeScore',trusted_score:'trustedNukeScore'};
        const patch = {};
        for (const [option,key] of Object.entries(mapping)) {
          const value = interaction.options.getInteger(option); if (value !== null) patch[key]=value;
        }
        const ratio = interaction.options.getNumber('young_ratio'); if (ratio !== null) patch.youngRatio=ratio;
        const banBots=interaction.options.getBoolean('ban_bots');if(banBots!==null)patch.banAttackingBots=banBots;
        const banUsers=interaction.options.getBoolean('ban_users');if(banUsers!==null)patch.banUserAttackers=banUsers;
        if (!Object.keys(patch).length) return 'Provide at least one threshold setting.';
        await savePolicy(interaction.guildId,{...conf.policy,...patch},db);
        message = 'Detection settings saved. Review /defense status and use observe mode to tune legitimate activity.';
      } else if (sub === 'alerts') {
        const channel = interaction.options.getChannel('channel');
        const me = await interaction.guild.members.fetchMe();
        const everyone=channel.permissionsFor(interaction.guild.roles.everyone);
        if (!everyone || everyone.has(PermissionFlagsBits.ViewChannel)) return 'Choose a staff-only channel hidden from @everyone.';
        if (!channel.permissionsFor(me)?.has([PermissionFlagsBits.ViewChannel,PermissionFlagsBits.SendMessages])) return 'Bot cannot view and send to that channel.';
        await savePolicy(interaction.guildId,{...conf.policy,alertChannelId:channel.id},db);
        message = 'Alert channel saved. Keep it visible only to trusted staff.';
      } else if (sub === 'trust') {
        if (action !== 'list' && !interaction.options.getBoolean('confirm')) return 'No changes made.';
        const user = action === 'list' ? null : interaction.options.getUser('user');
        const change = planTrustChange({policy:conf.policy,action,userId:user?.id??null,
          botId:interaction.client?.user?.id??null,ownerId:interaction.user.id});
        if (change.trusted) {
          await savePolicy(interaction.guildId,{...conf.policy,trustedActorIds:change.trusted},db);
          auditDetails = {action,userId:user.id};
        }
        message = change.message;
      } else if (sub === 'namefilter') {
        if (['mode','add','remove'].includes(action) && !interaction.options.getBoolean('confirm')) return 'No changes made.';
        const change = planNameFilterChange({filter:conf.policy.usernameFilter,action,mode:interaction.options.getString('mode'),
          kind:interaction.options.getString('kind'),pattern:interaction.options.getString('pattern')});
        if (change.filter) {
          await savePolicy(interaction.guildId,{...conf.policy,usernameFilter:change.filter},db);
          auditDetails = change.detail;
        }
        message = change.message;
      } else if (sub === 'incidents') {
        const rows = await recentIncidents(interaction.guildId,db);
        message = rows.length ? rows.map(r=>`${r.id} · ${r.rule_id} · ${r.mode} · ${r.status}`).join('\n') : 'No recorded incidents.';
      } else if (sub === 'inspect') {
        const id = interaction.options.getString('id'); if (!uuid.test(id)) return 'Invalid incident UUID.';
        const [[incident]]=await db.execute('SELECT * FROM defense_incidents WHERE guild_id=? AND id=?',[interaction.guildId,id]);
        if (!incident) return 'Incident not found in this server.';
        const evidence=jsonValue(incident.evidence);
        const summary=`${incident.rule_id} · ${incident.mode} · ${incident.status}\nActor: ${incident.actor_id || 'cohort / guild'} | Score: ${evidence.score}\n${(evidence.reasons || []).join('\n')}\n`;
        const actions = await incidentActions(interaction.guildId,id,db);
        const page=interaction.options.getInteger('page') || 1;
        const selected=actions.slice((page-1)*10,page*10);
        const [botActions]=await db.execute('SELECT id,actor_id,status,last_error FROM defense_bot_actions WHERE guild_id=? AND incident_id=? LIMIT 1',[interaction.guildId,id]);
        const botSummary=botActions.length?'\nAttacker ban: '+botActions.map(a=>`${a.id} · account ${a.actor_id} · ${a.status}${a.status==='applied'?' (confirmed at execution; current membership shown below)':''}${a.last_error?' · '+a.last_error.slice(0,100):''}`).join('\n'):'';
        const diagnosis=incident.actor_id?await inspectAttackerBan(interaction.guild,incident,db):'';
        const roleSummary=selected.length?`Action page ${page}/${Math.ceil(actions.length/10)}\n`+selected.map(a=>`${a.id} · role ${a.role_id} · ${a.status}${a.last_error?' · '+a.last_error.slice(0,40):''}`).join('\n'):
          incident.actor_id?'No role action was journaled for this actor.':'Cohort/guild incidents hold verification without identifying an account to ban.';
        message=summary+botSummary+'\n'+diagnosis+'\n'+roleSummary;
      } else if (sub === 'resolve') {
        const id = interaction.options.getString('id'); if (!uuid.test(id)) return 'Invalid incident UUID.';
        message = await resolveIncident(interaction.guildId,id,db) ? 'Incident resolved. Roles and verification hold remain until explicitly reviewed.' : 'No open incident found.';
      } else if (sub === 'release') {
        if (!interaction.options.getBoolean('confirm')) return 'No changes made.';
        await releaseHold(interaction.guildId,db); message = 'Verification hold released. Queued valid challenges can resume.';
      } else if (sub === 'restore') {
        if (!interaction.options.getBoolean('confirm')) return 'No changes made.';
        const id = interaction.options.getString('id'); if (!uuid.test(id)) return 'Invalid action UUID.';
        message = await restoreAction(interaction.guild,id,db);
      } else return 'Unknown defense command.';
      if (!readOnly) await auditEvent(interaction.guildId,interaction.user.id,`defense_${sub}`,auditDetails);
      return message;
    },{priority:50});
    await interaction.editReply({content:output.slice(0,1950),allowedMentions:{parse:[]}});
  } catch(error) {
    await interaction.editReply({content:`Defense command failed: ${redactSecrets(String(error.message)).slice(0,300)}`,allowedMentions:{parse:[]}});
  }
  return true;
}
