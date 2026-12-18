import {SlashCommandBuilder,PermissionFlagsBits,MessageFlags,AttachmentBuilder} from 'discord.js';
import {loadConfig} from '../config.js';
import {withGuildLock} from '../defense-lock.js';
import {redactSecrets} from '../core/secrets.js';
import {captureGuildSnapshot} from '../recovery/capture.js';
import {saveSnapshot,listSnapshots,exportSnapshot,importSnapshot,deleteSnapshot,getRestorePlan,
  cancelPlan,recoveryTimeline,validRecoveryId} from '../recovery/store.js';
import {prepareRecovery,requireRecoveryOwner,recoveryReport,repairSentinelReferences,actionCounts} from '../recovery/service.js';
import {executeRestorePlan,reconcileRestoreAction} from '../recovery/execute.js';
import {requireGuildOwner} from './owner-auth.js';

export const recoveryCommand=new SlashCommandBuilder().setName('recovery').setDescription('Owner-only encrypted configuration snapshots and selective restoration.')
  .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
  .addSubcommand(s=>s.setName('status').setDescription('View recovery configuration and its safety limits.'))
  .addSubcommand(s=>s.setName('snapshot').setDescription('Capture current roles, channels, overwrites, and supported guild settings.')
    .addStringOption(o=>o.setName('label').setDescription('Private snapshot label, max100characters.').setMaxLength(100)))
  .addSubcommand(s=>s.setName('list').setDescription('List encrypted snapshots saved for this server.')
    .addIntegerOption(o=>o.setName('page').setDescription('Page of 10 snapshots.').setMinValue(1).setMaxValue(10)))
  .addSubcommand(s=>s.setName('export').setDescription('Download an encrypted snapshot; keep the keyring separately.')
    .addStringOption(o=>o.setName('id').setDescription('Snapshot UUID').setRequired(true)))
  .addSubcommand(s=>s.setName('import').setDescription('Verify and import an encrypted snapshot for this same server.')
    .addAttachmentOption(o=>o.setName('file').setDescription('Encrypted .sentinel-snapshot.json export, max12MiB.').setRequired(true)))
  .addSubcommand(s=>s.setName('delete').setDescription('Delete an unreferenced snapshot; export a protected copy first.')
    .addStringOption(o=>o.setName('id').setDescription('Snapshot UUID').setRequired(true))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Approve deleting this saved snapshot.').setRequired(true)))
  .addSubcommand(s=>s.setName('plan').setDescription('Create a dry run and safety baseline; no Discord changes are applied.')
    .addStringOption(o=>o.setName('snapshot_id').setDescription('Snapshot UUID').setRequired(true))
    .addStringOption(o=>o.setName('mode').setDescription('Missing creates absent objects; rollback needs explicit selected IDs.').addChoices({name:'missing',value:'missing'},{name:'rollback',value:'rollback'}))
    .addStringOption(o=>o.setName('scope').setDescription('Types to include.').addChoices(...['all','roles','channels','settings'].map(value=>({name:value,value}))))
    .addStringOption(o=>o.setName('ids').setDescription('Comma-separated object IDs, max50; required for rollback.').setMaxLength(1200))
    .addBooleanOption(o=>o.setName('allow_privileged').setDescription('Explicitly allow recorded privilege increases. Defaultfalse.'))
    .addBooleanOption(o=>o.setName('allow_members').setDescription('Explicitly allow member-specific channel overwrites. Defaultfalse.'))
    .addBooleanOption(o=>o.setName('allow_downgrade').setDescription('Explicitly allow lowering guild verification/content filters. Defaultfalse.')))
  .addSubcommand(s=>s.setName('inspect').setDescription('Inspect planned changes and durable action status before execution.')
    .addStringOption(o=>o.setName('plan_id').setDescription('Restore plan UUID').setRequired(true))
    .addIntegerOption(o=>o.setName('page').setDescription('Page of 5 actions; report provides all details.').setMinValue(1).setMaxValue(500)))
  .addSubcommand(s=>s.setName('execute').setDescription('Apply one reviewed bounded batch. Does not delete objects or restore member roles.')
    .addStringOption(o=>o.setName('plan_id').setDescription('Reviewed restore plan UUID').setRequired(true))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Approve this batch after inspecting the dry run.').setRequired(true))
    .addIntegerOption(o=>o.setName('limit').setDescription('Maximum actions in this batch, default5.').setMinValue(1).setMaxValue(10)))
  .addSubcommand(s=>s.setName('reconcile').setDescription('Resolve one uncertain call using exact target and bot audit evidence.')
    .addStringOption(o=>o.setName('plan_id').setDescription('Restore plan UUID').setRequired(true))
    .addStringOption(o=>o.setName('action_id').setDescription('Uncertain action UUID').setRequired(true))
    .addStringOption(o=>o.setName('target_id').setDescription('Exact Discord object ID; names never establish ownership.').setRequired(true))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Approve corroborating this exact object.').setRequired(true)))
  .addSubcommand(s=>s.setName('cancel').setDescription('Stop future actions; existing changes and verification hold remain.')
    .addStringOption(o=>o.setName('plan_id').setDescription('Restore plan UUID').setRequired(true))
    .addBooleanOption(o=>o.setName('confirm').setDescription('Approve stopping further actions in this plan.').setRequired(true)))
  .addSubcommand(s=>s.setName('report').setDescription('Download the full private plan, per-object results, warnings and ID mappings.')
    .addStringOption(o=>o.setName('plan_id').setDescription('Restore plan UUID').setRequired(true)))
  .addSubcommand(s=>s.setName('timeline').setDescription('Download bounded security, containment, and recovery timeline metadata.')
    .addIntegerOption(o=>o.setName('hours').setDescription('Look back1–720hours, default24.').setMinValue(1).setMaxValue(720)));

const uuidOption=(interaction,name)=>{
  const value=interaction.options.getString(name);
  if(!validRecoveryId(value)) throw new Error('Enter a valid recovery UUID');
  return value;
};
export async function downloadEncryptedSnapshot(attachment,fetcher=fetch) {
  let url;try {url=new URL(attachment?.url);}catch {throw new Error('Invalid snapshot attachment');}
  if(url.protocol!=='https:'||url.username||url.password||(url.port&&url.port!=='443')||
      !['cdn.discordapp.com','media.discordapp.net'].includes(url.hostname)||!/^\/(?:ephemeral-)?attachments\//.test(url.pathname)||
      !Number.isSafeInteger(attachment.size)||attachment.size<1||attachment.size>12*1024*1024) throw new Error('Use a Discord snapshot attachment no larger than12MiB');
  const response=await fetcher(url.toString(),{redirect:'error',signal:AbortSignal.timeout(8000)});
  if(!response.ok||!response.body) throw new Error('Snapshot attachment could not be downloaded');
  const declared=Number(response.headers?.get('content-length')||0);
  if(declared>12*1024*1024) throw new Error('Snapshot attachment exceeds the size limit');
  const chunks=[];let bytes=0;
  for await(const chunk of response.body) {bytes+=chunk.length;if(bytes>12*1024*1024) throw new Error('Snapshot attachment exceeds the size limit');chunks.push(Buffer.from(chunk));}
  return Buffer.concat(chunks);
}

export async function handleRecoveryCommand(interaction,services={}) {
  if(!interaction.isChatInputCommand()||interaction.commandName!=='recovery') return false;
  await interaction.deferReply({flags:MessageFlags.Ephemeral});
  if(!interaction.guild) {
    await interaction.editReply('Only the actual server owner can inspect or operate recovery.');return true;
  }
  try {
    const guild=await (services.requireGuildOwner||requireGuildOwner)(interaction);
    const config=(services.loadConfig||loadConfig)(),sub=interaction.options.getSubcommand();
    if(!config.recoveryEnabled&&!['status','list','timeline'].includes(sub)) {
      await interaction.editReply('Recovery is disabled. Generate a private keyring, set RECOVERY_ENABLED=true and RECOVERY_KEY_FILE (or RECOVERY_KEYS_JSON), then restart.');return true;
    }
    if(['execute','reconcile','cancel','delete'].includes(sub)&&interaction.options.getBoolean('confirm')!==true) {
      await interaction.editReply('No changes made.');return true;
    }
    const actorId=interaction.user.id,keyring=config.recoveryKeys,lock=services.withGuildLock||withGuildLock;
    let result;
    if(sub==='execute') {
      const id=uuidOption(interaction,'plan_id');
      const summary=await executeRestorePlan(guild,id,actorId,keyring,{limit:interaction.options.getInteger('limit')||5});
      let refs=[];
      if(summary.status==='completed') refs=await lock(guild.id,db=>repairSentinelReferences(db,guild,id,actorId,keyring),{priority:20});
      result=`Plan ${id}: **${summary.status}**\nActions: ${JSON.stringify(summary.counts)}\n${summary.message}\n`+
        `Reference conflicts: ${refs.filter(item=>item.status==='conflict').length}. Review /recovery report before separately releasing the verification hold.`;
    } else if(sub==='reconcile') {
      const summary=await reconcileRestoreAction(guild,uuidOption(interaction,'plan_id'),uuidOption(interaction,'action_id'),interaction.options.getString('target_id'),actorId,keyring);
      result=summary.message;
    } else {
      const importBytes=sub==='import'?await downloadEncryptedSnapshot(interaction.options.getAttachment('file')):null;
      result=await lock(guild.id,async db=>{
        await requireRecoveryOwner(guild,actorId);
        switch(sub) {
          case 'status':return `**Configuration recovery**\nEnabled: ${config.recoveryEnabled}\nSnapshots: encrypted metadata only; no messages/member assignments.\nDry-run plans expire after1hour; batches max10actions.\nPhase5 dashboard/platform is not included.`;
          case 'snapshot': {
            const snapshot=await captureGuildSnapshot(guild,actorId);
            const row=await saveSnapshot(db,snapshot,actorId,interaction.options.getString('label'),keyring);
            return `Snapshot **${row.id}** saved encrypted. ${row.summary.roles}roles, ${row.summary.channels}channels. Export it and keep the keyring separately.`;
          }
          case 'list': {
            const rows=await listSnapshots(db,guild.id),page=interaction.options.getInteger('page')||1;
            return rows.slice((page-1)*10,page*10).map(row=>`${row.id} · ${row.label} · ${row.summary.roles}roles/${row.summary.channels}channels`).join('\n')||'No snapshots on this page.';
          }
          case 'export': {
            const id=uuidOption(interaction,'id'),data=await exportSnapshot(db,guild.id,id,keyring);
            return {content:'Encrypted backup. Retain its separate keyring; a lost key cannot be recovered by the bot.',files:[new AttachmentBuilder(data,{name:`${id}.sentinel-snapshot.json`})]};
          }
          case 'import': {
            const row=await importSnapshot(db,guild.id,actorId,importBytes,keyring);
            return `Authenticated same-server backup imported as **${row.id}**.`;
          }
          case 'delete':return await deleteSnapshot(db,guild.id,uuidOption(interaction,'id'),actorId)?'Unreferenced snapshot deleted.':'Snapshot not found.';
          case 'plan': {
            const raw=interaction.options.getString('ids');
            const record=await prepareRecovery(db,guild,uuidOption(interaction,'snapshot_id'),actorId,{
              mode:interaction.options.getString('mode')||'missing',scope:interaction.options.getString('scope')||'all',
              ids:raw?raw.split(',').map(id=>id.trim()):null,allowPrivileged:interaction.options.getBoolean('allow_privileged')===true,
              allowMemberOverwrites:interaction.options.getBoolean('allow_members')===true,allowSecurityDowngrade:interaction.options.getBoolean('allow_downgrade')===true
            },keyring);
            return `Dry run **${record.id}** saved; no Discord changes applied.\n${JSON.stringify(record.counts)}\nSafety snapshot: ${record.safetySnapshotId}\nInspect and download /recovery report before executing. Exact hierarchy positions, messages, and member role assignments are not restored.`;
          }
          case 'inspect': {
            const record=await getRestorePlan(db,guild.id,uuidOption(interaction,'plan_id'),keyring),page=interaction.options.getInteger('page')||1;
            const items=record.plan.actions.slice((page-1)*5,page*5);
            return `**Plan ${record.id} · ${record.status}**\n${JSON.stringify(actionCounts(record.actions))}\nPage ${page}/${Math.max(1,Math.ceil(record.actions.length/5))}\n`+
              items.map(action=>`${action.id} · ${action.kind} · ${action.oldId} · ${record.actions.find(row=>row.id===action.id)?.status}\n${action.reason||'Download report for full before/after fields.'}`).join('\n');
          }
          case 'cancel':return await cancelPlan(db,guild.id,uuidOption(interaction,'plan_id'),actorId)?'Plan cancelled. Applied changes and verification hold remain for owner review.':'Plan is already complete or cancelled.';
          case 'report': {
            const id=uuidOption(interaction,'plan_id'),record=await getRestorePlan(db,guild.id,id,keyring);
            const [[summary]]=await db.execute(`SELECT hold,(SELECT COUNT(*) FROM defense_incidents WHERE guild_id=? AND status='open' AND mode='enforce') incidents,
              (SELECT COUNT(*) FROM recovery_restore_plans WHERE guild_id=? AND status IN ('running','review')) blockers FROM defense_guilds WHERE guild_id=?`,[guild.id,guild.id,guild.id]);
            return {content:`Plan ${record.status}. Open enforcement incidents: ${summary?.incidents??'unknown'}. Unresolved plans: ${summary?.blockers??'unknown'}. Review /defense status and the attached report. ${summary?.hold?'After resolving blockers use /defense release explicitly.':'No release performed.'}`,
              files:[new AttachmentBuilder(Buffer.from(JSON.stringify(recoveryReport(record),(_,value)=>typeof value==='string'?redactSecrets(value):value,2)),{name:`recovery-${id}.json`})]};
          }
          case 'timeline': {
            const rows=await recoveryTimeline(db,guild.id,{hours:interaction.options.getInteger('hours')||24,limit:200});
            return {content:`${rows.length} most recent matching timeline entries (maximum200). Metadata only.`,
              files:[new AttachmentBuilder(Buffer.from(JSON.stringify({guildId:guild.id,events:rows},null,2)),{name:'sentinel-incident-timeline.json'})]};
          }
          default:return 'Unknown recovery command.';
        }
      },{priority:10});
    }
    if(typeof result==='string') result={content:String(redactSecrets(result)).slice(0,1950)};
    await interaction.editReply({...result,allowedMentions:{parse:[]}});
  } catch(error) {
    await interaction.editReply({content:`Recovery stopped safely: ${String(redactSecrets(String(error.message))).slice(0,500)}`,allowedMentions:{parse:[]}});
  }
  return true;
}
