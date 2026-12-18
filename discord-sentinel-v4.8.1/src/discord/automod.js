import {
  AutoModerationActionType as Action, AutoModerationRuleEventType as Event,
  AutoModerationRuleTriggerType as Trigger, AutoModerationRuleKeywordPresetType as Preset,
  ChannelType, MessageFlags, PermissionFlagsBits as Permission, SlashCommandBuilder
} from 'discord.js';
import { withGuildLock } from '../defense-lock.js';
import { jsonValue } from '../defense-store.js';
import { redactSecrets } from '../core/secrets.js';
import {requireGuildOwner} from './owner-auth.js';

const SLOTS = ['mentions','spam','language'];
const sort = values => [...values].sort((a,b)=>String(a).localeCompare(String(b)));
function ids(value) {
  if (Array.isArray(value)) return sort(value.map(item=>typeof item==='string'?item:item.id));
  if (value?.keys) return sort([...value.keys()]);
  return [];
}

/** Compare all rule fields controlled by this release, with API defaults normalized. */
export function canonicalAutomodRule(rule) {
  const metadata=rule.triggerMetadata || {};
  return {
    name:rule.name,eventType:rule.eventType,triggerType:rule.triggerType,enabled:rule.enabled===true,
    triggerMetadata:{
      keywordFilter:sort(metadata.keywordFilter || []),regexPatterns:sort(metadata.regexPatterns || []),
      presets:sort(metadata.presets || []),allowList:sort(metadata.allowList || []),
      mentionTotalLimit:metadata.mentionTotalLimit ?? null,
      mentionRaidProtectionEnabled:metadata.mentionRaidProtectionEnabled===true
    },
    actions:(rule.actions || []).map(action=>({type:action.type,metadata:{
      channelId:action.metadata?.channelId ?? action.metadata?.channel?.id ?? action.metadata?.channel ?? null,
      durationSeconds:action.metadata?.durationSeconds ?? null,customMessage:action.metadata?.customMessage ?? null
    }})).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b))),
    exemptRoles:ids(rule.exemptRoles),exemptChannels:ids(rule.exemptChannels)
  };
}
const matches = (rule,definition) => JSON.stringify(canonicalAutomodRule(rule))===JSON.stringify(definition);

/** Native rules continue to run at Discord while the application is disconnected. */
export function buildAutomodPlan({profile='balanced',mode='observe',alertChannelId}={}) {
  if (!['balanced','strict'].includes(profile)) throw new Error('Profile must be balanced or strict');
  if (!['observe','enforce'].includes(mode)) throw new Error('Mode must be observe or enforce');
  if (typeof alertChannelId!=='string' || !/^\d{16,22}$/.test(alertChannelId)) throw new Error('A valid private alert channel is required');
  const actions=[...(mode==='enforce'?[{type:Action.BlockMessage}]:[]),
    {type:Action.SendAlertMessage,metadata:{channel:alertChannelId}}];
  const make=(slot,name,triggerType,triggerMetadata)=>({slot,options:{
    name,eventType:Event.MessageSend,triggerType,triggerMetadata,actions,enabled:true,exemptRoles:[],exemptChannels:[]
  }});
  return [
    make('mentions','Spectrum Security · mention raids',Trigger.MentionSpam,{mentionTotalLimit:5,mentionRaidProtectionEnabled:true}),
    make('spam','Spectrum Security · spam',Trigger.Spam,{}),
    ...(profile==='strict'?[make('language','Spectrum Security · language presets',Trigger.KeywordPreset,
      {presets:[Preset.Profanity,Preset.SexualContent,Preset.Slurs],allowList:[]})]:[])
  ];
}

export async function readManagedAutomod(guildId,db) {
  const [rows]=await db.execute('SELECT * FROM managed_automod_rules WHERE guild_id=? ORDER BY slot',[guildId]);
  return rows.map(row=>({...row,definition:jsonValue(row.definition)}));
}
async function journal(guildId,slot,ruleId,status,definition,db) {
  await db.execute(`INSERT INTO managed_automod_rules (guild_id,slot,rule_id,status,definition,updated_ms)
    VALUES (?,?,?,?,?,?) ON DUPLICATE KEY UPDATE rule_id=VALUES(rule_id),status=VALUES(status),
    definition=VALUES(definition),updated_ms=VALUES(updated_ms)`,
    [guildId,slot,ruleId,status,JSON.stringify(definition),Date.now()]);
}
function ruleOwned(rule,guild) { return rule && rule.creatorId===guild.client.user.id; }

async function mutateSlot(guild,slot,options,row,rules,db) {
  if (row && ['running','review'].includes(row.status)) return `${slot}: ${row.status}; manual review required, no API call attempted.`;
  let current=null,ruleId=row?.rule_id || null;
  if (ruleId) {
    // Recheck the specific tracked rule immediately before planning its update;
    // an earlier full-list fetch may precede another administrator's change.
    let rule;
    try {rule=await guild.autoModerationRules.fetch({autoModerationRule:ruleId,force:true,cache:false});}
    catch {
      return `${slot}: tracked rule could not be freshly checked; no changes made. Review native rules in Discord.`;
    }
    if (!ruleOwned(rule,guild) || !row.definition?.current || !matches(rule,row.definition.current)) {
      await journal(guild.id,slot,ruleId,'review',{...row.definition,error:'Tracked rule missing, creator changed, or rule definition drifted'},db);
      return `${slot}: tracked rule changed or is unavailable; manual review required.`;
    }
    current=canonicalAutomodRule(rule);
    rules.set(ruleId,rule);
  } else if (row?.definition?.current) {
    await journal(guild.id,slot,null,'review',{...row.definition,error:'Missing saved rule ID'},db);
    return `${slot}: missing rule ID; manual review required.`;
  }
  const desired=options ? canonicalAutomodRule(options) : current ? {...current,enabled:false} : null;
  if (!desired) return `${slot}: no owned rule to disable.`;
  if (current && JSON.stringify(current)===JSON.stringify(desired)) {
    // No mutation is necessary, including repeated disabled requests.
    return `${slot}: already ${current.enabled?'active':'disabled'} (${ruleId}).`;
  }
  if (!ruleId) {
    const conflict=[...rules.values()].some(rule=>rule.triggerType===desired.triggerType);
    if (conflict) return `${slot}: an existing native rule uses this trigger; left unchanged. Review it in Discord.`;
  }
  const definition={version:1,current,target:desired};
  // Any crash after running has an uncertain API outcome. Such rows are never
  // adopted by name or automatically retried by a later command.
  await journal(guild.id,slot,ruleId,'planned',definition,db);
  await journal(guild.id,slot,ruleId,'running',definition,db);
  try {
    let actual;
    if (ruleId) {
      const {triggerType,...edit}=options || {enabled:false};
      actual=await guild.autoModerationRules.edit(ruleId,{...edit,reason:'Spectrum Security owner-approved native AutoMod update'});
    } else {
      actual=await guild.autoModerationRules.create({...options,reason:'Spectrum Security owner-approved native AutoMod setup'});
      ruleId=actual.id;
    }
    if (!ruleOwned(actual,guild) || !matches(actual,desired)) throw new Error('Discord returned an unexpected rule definition; inspect the native rule manually');
    await journal(guild.id,slot,ruleId,desired.enabled?'active':'disabled',
      {version:1,current:canonicalAutomodRule(actual),target:null},db);
    rules.set(ruleId,actual);
    return `${slot}: ${desired.enabled?'active':'disabled'} (${ruleId}).`;
  } catch(error) {
    const safe=redactSecrets(String(error.message)).slice(0,200);
    await journal(guild.id,slot,ruleId,'review',{...definition,error:safe},db);
    return `${slot}: operation needs manual review (${safe}). No automatic retry will occur.`;
  }
}

async function verifiedRules(guild) {
  const me=await guild.members.fetchMe({force:true});
  if (!me.permissions.has(Permission.ManageGuild)) throw new Error('Bot needs Manage Server to manage native AutoMod rules');
  if (!guild.autoModerationRules?.fetch || !guild.autoModerationRules.create || !guild.autoModerationRules.edit)
    throw new Error('Native AutoMod management is unavailable in this server');
  return {me,rules:await guild.autoModerationRules.fetch({cache:false})};
}
async function privateAlert(guild,db,me) {
  const [[gate]]=await db.execute('SELECT alert_channel_id FROM guild_security WHERE guild_id=?',[guild.id]);
  let channelId=gate?.alert_channel_id;
  if (!channelId) {
    const [[defense]]=await db.execute('SELECT policy FROM defense_guilds WHERE guild_id=?',[guild.id]);
    channelId=defense ? jsonValue(defense.policy).alertChannelId : null;
  }
  if (!channelId) {
    const [[route]]=await db.execute(`SELECT channel_id FROM guild_alert_channels
      WHERE guild_id=? AND category IN ('all','spam','antinuke') ORDER BY category,channel_id LIMIT 1`,[guild.id]);
    channelId=route?.channel_id;
  }
  if (!channelId) throw new Error('Choose a private staff alert channel using /security alerts or /defense alerts first');
  if(typeof channelId!=='string'||!/^\d{16,22}$/.test(channelId))
    throw new Error('Stored alert channel ID is invalid; choose a private channel again using /security alerts or /defense alerts');
  const channel=await guild.channels.fetch(channelId,{force:true});
  const everyone=channel?.permissionsFor(guild.roles.everyone);
  const bot=channel?.permissionsFor(me);
  if (!channel || channel.type!==ChannelType.GuildText || !everyone || everyone.has(Permission.ViewChannel) ||
      !bot?.has([Permission.ViewChannel,Permission.SendMessages])) {
    throw new Error('Alert channel must be a text channel hidden from @everyone where the bot can view and send');
  }
  return channel.id;
}

export async function configureAutomod(guild,{profile='balanced',mode='observe'},db) {
  const {me,rules}=await verifiedRules(guild);
  const alertChannelId=await privateAlert(guild,db,me);
  const rows=await readManagedAutomod(guild.id,db),bySlot=new Map(rows.map(row=>[row.slot,row]));
  const plan=buildAutomodPlan({profile,mode,alertChannelId}),output=[];
  for (const item of plan) output.push(await mutateSlot(guild,item.slot,item.options,bySlot.get(item.slot),rules,db));
  if (profile==='balanced' && bySlot.has('language')) output.push(await mutateSlot(guild,'language',null,bySlot.get('language'),rules,db));
  return `**Native AutoMod · ${profile} · ${mode}**\n${output.join('\n')}\n`+
    (mode==='observe'?'Observe sends staff alerts without blocking messages.':'Enforce blocks matching messages and sends staff alerts.');
}
export async function disableAutomod(guild,db) {
  const {rules}=await verifiedRules(guild),rows=await readManagedAutomod(guild.id,db),output=[];
  for (const slot of SLOTS) {
    const row=rows.find(item=>item.slot===slot);
    if (row) output.push(await mutateSlot(guild,slot,null,row,rules,db));
  }
  return output.length ? output.join('\n') : 'No Spectrum Security-managed native rules are recorded. Existing server rules were left unchanged.';
}
export async function automodStatus(guild,db) {
  const {rules}=await verifiedRules(guild),rows=await readManagedAutomod(guild.id,db);
  if (!rows.length) return 'No Spectrum Security-managed native rules are recorded. Use /automod setup as the server owner.';
  return '**Native AutoMod journal**\n'+rows.map(row=>{
    const rule=rules.get(row.rule_id),verified=ruleOwned(rule,guild) && row.definition?.current && matches(rule,row.definition.current);
    const state=verified && !['running','review'].includes(row.status) ? 'definition verified' : 'manual review required';
    return `${row.slot}: ${row.status} · ${row.rule_id || 'ID unknown'} · ${state}`;
  }).join('\n');
}

export const automodCommand=new SlashCommandBuilder().setName('automod').setDescription('Manage Spectrum Security-owned Discord-native content filters.')
  .setDefaultMemberPermissions(Permission.ManageGuild)
  .addSubcommand(s=>s.setName('setup').setDescription('Owner: configure native mention/spam filters and optional language presets.')
    .addStringOption(o=>o.setName('profile').setDescription('Strict also enables Discord language presets.').setRequired(true)
      .addChoices({name:'balanced',value:'balanced'},{name:'strict',value:'strict'}))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Approve these native rule changes.').setRequired(true))
    .addStringOption(o=>o.setName('mode').setDescription('Observe alerts only; enforce also blocks. Default: observe.')
      .addChoices({name:'observe',value:'observe'},{name:'enforce',value:'enforce'})))
  .addSubcommand(s=>s.setName('status').setDescription('View tracked native rule IDs and definition checks.'))
  .addSubcommand(s=>s.setName('disable').setDescription('Owner: disable only unchanged rules created and tracked by Spectrum Security.')
    .addBooleanOption(o=>o.setName('confirm').setDescription('Approve disabling Spectrum Security-owned native rules.').setRequired(true)));

export async function handleAutomodCommand(interaction,services={}) {
  if (!interaction.isChatInputCommand() || interaction.commandName!=='automod') return false;
  await interaction.deferReply({flags:MessageFlags.Ephemeral});
  const sub=interaction.options.getSubcommand();
  const ownerRequired=sub!=='status',manager=interaction.memberPermissions?.has(Permission.ManageGuild)===true;
  const owner=services.requireGuildOwner||requireGuildOwner;
  try {
    if(!interaction.guild||interaction.guild.id!==interaction.guildId)
      throw new Error('Server managers can view AutoMod; only the actual owner can change it inside their server.');
    if(ownerRequired||!manager)await owner(interaction);
    if(ownerRequired&&interaction.options.getBoolean('confirm')!==true) {
      await interaction.editReply({content:'No native rules changed.',allowedMentions:{parse:[]}});return true;
    }
    const output=await (services.withGuildLock || withGuildLock)(interaction.guildId,async db=>{
      // Ownership may transfer while this command waits behind other work.
      const guild=ownerRequired||!manager?await owner(interaction):interaction.guild;
      if (sub==='status') return automodStatus(guild,db);
      if (sub==='disable') return disableAutomod(guild,db);
      if (sub==='setup') return configureAutomod(guild,{
        profile:interaction.options.getString('profile'),mode:interaction.options.getString('mode') || 'observe'
      },db);
      return 'Unknown AutoMod command.';
    },{priority:50});
    await interaction.editReply({content:redactSecrets(output).slice(0,1950),allowedMentions:{parse:[]}});
  } catch(error) {
    await interaction.editReply({content:`Native AutoMod unavailable or needs review: ${redactSecrets(String(error.message)).slice(0,300)}`,allowedMentions:{parse:[]}});
  }
  return true;
}
