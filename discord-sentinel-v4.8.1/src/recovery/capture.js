import {validateSnapshot,SUPPORTED_CHANNEL_TYPES} from './schema.js';

const permissionBits=value=>String(value?.bitfield??value??'0');
const values=collection=>collection?.values?[...collection.values()]:[];
const sameGuild=(entity,guildId)=>(entity.guildId??entity.guild?.id)===guildId;

/** Fresh REST reads, metadata only. Discord does not provide an atomic guild snapshot. */
export async function captureGuildSnapshot(guild,actorId,{now=Date.now()}={}) {
  if(!guild?.id||typeof guild.fetch!=='function')throw new Error('Guild cannot be captured');
  const fresh=await guild.fetch();
  if(!fresh||fresh.id!==guild.id)throw new Error('Fresh guild identity mismatch');
  const [allRoles,allChannels]=await Promise.all([fresh.roles.fetch(),fresh.channels.fetch()]);
  const roles=values(allRoles).map(role=>{
    if(!sameGuild(role,fresh.id))throw new Error('Role belongs to another guild');
    return {id:role.id,name:role.name,color:role.color??0,hoist:Boolean(role.hoist),mentionable:Boolean(role.mentionable),
      permissions:permissionBits(role.permissions),position:role.position??0,managed:Boolean(role.managed),everyone:role.id===fresh.id};
  });
  const warnings=['Configuration was read using multiple REST calls; Discord does not provide an atomic snapshot.',
    'Managed roles are reference metadata and cannot be recreated or edited by recovery.',
    'Exact role/channel ordering and original IDs cannot be guaranteed when objects are reconstructed.'];
  const channels=[];let skipped=0;
  for(const channel of values(allChannels)) {
    if(!channel)continue;
    if(!sameGuild(channel,fresh.id))throw new Error('Channel belongs to another guild');
    if(!SUPPORTED_CHANNEL_TYPES.includes(channel.type)||channel.isThread?.()) {skipped++;continue;}
    const forum=[15,16].includes(channel.type);
    const availableTags=forum?(channel.availableTags||[]).map(tag=>({id:tag.id,name:tag.name,moderated:Boolean(tag.moderated),
      emojiId:tag.emojiId??tag.emoji?.id??null,emojiName:tag.emojiName??tag.emoji?.name??null})):[];
    const emoji=forum?channel.defaultReactionEmoji:null;
    channels.push({id:channel.id,type:channel.type,name:channel.name,parentId:channel.parentId??null,position:channel.rawPosition??channel.position??0,
      topic:channel.topic??null,nsfw:Boolean(channel.nsfw),rateLimitPerUser:channel.rateLimitPerUser??0,
      bitrate:channel.bitrate??null,userLimit:channel.userLimit??null,rtcRegion:channel.rtcRegion??null,
      videoQualityMode:channel.videoQualityMode??null,defaultAutoArchiveDuration:channel.defaultAutoArchiveDuration??null,
      permissionOverwrites:values(channel.permissionOverwrites?.cache).map(overwrite=>({id:overwrite.id,type:overwrite.type,
        allow:permissionBits(overwrite.allow),deny:permissionBits(overwrite.deny)})),
      availableTags,defaultReactionEmoji:emoji?{emojiId:emoji.emojiId??emoji.id??null,emojiName:emoji.emojiName??emoji.name??null}:null,
      defaultSortOrder:forum?channel.defaultSortOrder??null:null,defaultForumLayout:forum?channel.defaultForumLayout??null:null,
      defaultThreadRateLimitPerUser:forum?channel.defaultThreadRateLimitPerUser??0:0});
  }
  if(skipped)warnings.push(`${skipped} unsupported channel or thread records were excluded.`);
  if(channels.some(channel=>channel.availableTags.some(tag=>tag.emojiId)||channel.defaultReactionEmoji?.emojiId))
    warnings.push('Custom emoji references were captured as IDs; deleted emoji assets cannot be reconstructed.');
  return validateSnapshot({version:1,guildId:fresh.id,capturedBy:actorId,createdAt:now,
    guild:{name:fresh.name,description:fresh.description??null,verificationLevel:fresh.verificationLevel??0,
      explicitContentFilter:fresh.explicitContentFilter??0,defaultMessageNotifications:fresh.defaultMessageNotifications??0,
      afkTimeout:fresh.afkTimeout??300,afkChannelId:fresh.afkChannelId??null,systemChannelId:fresh.systemChannelId??null,
      systemChannelFlags:permissionBits(fresh.systemChannelFlags),preferredLocale:fresh.preferredLocale??'en-US'},
    roles,channels,warnings,excluded:['Message and thread/post history','Member records and role assignments','Invites and bans',
      'Webhook credentials and integrations','Emoji, sticker, icon and banner asset bytes','Native AutoMod rules and third-party bot configuration']});
}
