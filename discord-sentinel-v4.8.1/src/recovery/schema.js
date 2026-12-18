export const SNAPSHOT_VERSION = 1;
export const MAX_SNAPSHOT_BYTES = 8 * 1024 * 1024;
export const SUPPORTED_CHANNEL_TYPES = Object.freeze([0,2,4,5,13,15,16]);
const snowflake=/^[1-9]\d{15,21}$/;
const MAX_PERMISSION=(1n<<128n)-1n;
const own=(value,key)=>Object.hasOwn(value,key);
const fail=()=>{throw new TypeError('Invalid or unsupported recovery snapshot');};

/** Stable JSON without accessors, prototypes, cycles, non-finite values or coercion. */
export function canonicalJson(value) {
  const seen=new WeakSet();let nodes=0;
  function visit(input,depth) {
    if(depth>24||++nodes>500_000) fail();
    if(input===null||typeof input==='boolean'||typeof input==='string') return input;
    if(typeof input==='number') {if(!Number.isFinite(input)) fail();return input;}
    if(typeof input!=='object'||seen.has(input)) fail();
    seen.add(input);
    const descriptors=Object.getOwnPropertyDescriptors(input);
    let result;
    if(Array.isArray(input)) {
      if(input.length>100_000) fail();
      result=[];
      for(let i=0;i<input.length;i++) {
        const descriptor=descriptors[i];
        if(!descriptor||!own(descriptor,'value')) fail();
        result.push(visit(descriptor.value,depth+1));
      }
      if(Object.keys(descriptors).some(key=>key!=='length'&&!/^(0|[1-9]\d*)$/.test(key))) fail();
    } else {
      if(![Object.prototype,null].includes(Object.getPrototypeOf(input))) fail();
      result=Object.create(null);
      for(const key of Object.keys(descriptors).sort()) {
        const descriptor=descriptors[key];
        if(['__proto__','constructor','prototype'].includes(key)||!own(descriptor,'value')||!descriptor.enumerable) fail();
        result[key]=visit(descriptor.value,depth+1);
      }
    }
    seen.delete(input);return result;
  }
  return JSON.stringify(visit(value,0));
}
function shape(value,allowed,required=[]) {
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!allowed.includes(key))) fail();
  if(required.some(key=>!own(value,key))) fail();
}
function text(value,max,{nullable=false,min=0,multiline=false}={}) {
  if(nullable&&value===null) return null;
  if(typeof value!=='string'||value.length<min||value.length>max||
      (multiline?/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/:/[\u0000-\u001F\u007F]/).test(value)) fail();
  return value;
}
function integer(value,min,max) {if(!Number.isSafeInteger(value)||value<min||value>max) fail();return value;}
function bool(value) {if(typeof value!=='boolean') fail();return value;}
function id(value,nullable=false) {if(nullable&&value===null)return null;if(typeof value!=='string'||!snowflake.test(value))fail();return value;}
function bits(value) {
  if(typeof value!=='string'||!/^\d{1,39}$/.test(value))fail();
  const number=BigInt(value);if(number>MAX_PERMISSION)fail();return number.toString();
}
function optionalNumber(value,min,max) {return value===null?null:integer(value,min,max);}
function uniqueText(values,max) {
  if(!Array.isArray(values)||values.length>max)fail();
  return [...new Set(values.map(value=>text(value,300,{min:1})))];
}
function reaction(value) {
  if(value===null)return null;
  shape(value,['emojiId','emojiName']);
  const emojiId=id(value.emojiId??null,true),emojiName=text(value.emojiName??null,100,{nullable:true,min:1});
  if((emojiId===null)===(emojiName===null))fail();
  return {emojiId,emojiName};
}

/** Validate authenticated snapshots again before they authorize a restore plan. */
export function validateSnapshot(input) {
  const serialized=canonicalJson(input);
  if(Buffer.byteLength(serialized)>MAX_SNAPSHOT_BYTES)fail();
  const value=JSON.parse(serialized);
  shape(value,['version','guildId','capturedBy','createdAt','guild','roles','channels','warnings','excluded'],
    ['version','guildId','capturedBy','createdAt','guild','roles','channels','warnings','excluded']);
  if(value.version!==SNAPSHOT_VERSION)fail();
  const guildId=id(value.guildId),capturedBy=id(value.capturedBy),createdAt=integer(value.createdAt,1,8_640_000_000_000_000);
  shape(value.guild,['name','description','verificationLevel','explicitContentFilter','defaultMessageNotifications','afkTimeout',
    'afkChannelId','systemChannelId','systemChannelFlags','preferredLocale'],['name']);
  const guild={name:text(value.guild.name,100,{min:1}),description:text(value.guild.description??null,1000,{nullable:true,multiline:true}),
    verificationLevel:integer(value.guild.verificationLevel??0,0,4),explicitContentFilter:integer(value.guild.explicitContentFilter??0,0,2),
    defaultMessageNotifications:integer(value.guild.defaultMessageNotifications??0,0,1),afkTimeout:integer(value.guild.afkTimeout??300,0,86400),
    afkChannelId:id(value.guild.afkChannelId??null,true),systemChannelId:id(value.guild.systemChannelId??null,true),
    systemChannelFlags:bits(value.guild.systemChannelFlags??'0'),preferredLocale:text(value.guild.preferredLocale??'en-US',32,{min:2})};
  if(BigInt(guild.systemChannelFlags)>0xffffffffn) fail();
  if(!/^[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*$/.test(guild.preferredLocale))fail();
  if(!Array.isArray(value.roles)||value.roles.length<1||value.roles.length>1000||!Array.isArray(value.channels)||value.channels.length>1000)fail();
  const roleIds=new Set();
  const roles=value.roles.map(role=>{
    shape(role,['id','name','color','hoist','mentionable','permissions','position','managed','everyone'],
      ['id','name','permissions','managed','everyone']);
    const roleId=id(role.id);
    if(roleIds.has(roleId))fail();roleIds.add(roleId);
    const everyone=bool(role.everyone);
    if(everyone!==(roleId===guildId))fail();
    const result={id:roleId,name:text(role.name,100,{min:1}),color:integer(role.color??0,0,0xffffff),
      hoist:bool(role.hoist??false),mentionable:bool(role.mentionable??false),permissions:bits(role.permissions),
      position:integer(role.position??0,0,10000),managed:bool(role.managed),everyone};
    if(everyone&&result.managed)fail();
    return result;
  }).sort((a,b)=>a.position-b.position||a.id.localeCompare(b.id));
  if(roles.filter(role=>role.everyone).length!==1)fail();
  const channelIds=new Set();let overwriteCount=0;
  const channels=value.channels.map(channel=>{
    shape(channel,['id','type','name','parentId','position','topic','nsfw','rateLimitPerUser','bitrate','userLimit','rtcRegion',
      'videoQualityMode','defaultAutoArchiveDuration','permissionOverwrites','availableTags','defaultReactionEmoji','defaultSortOrder',
      'defaultForumLayout','defaultThreadRateLimitPerUser'],['id','type','name','permissionOverwrites']);
    const channelId=id(channel.id);
    if(channelIds.has(channelId)||roleIds.has(channelId))fail();channelIds.add(channelId);
    if(!SUPPORTED_CHANNEL_TYPES.includes(channel.type))fail();
    if(!Array.isArray(channel.permissionOverwrites)||channel.permissionOverwrites.length>250)fail();
    overwriteCount+=channel.permissionOverwrites.length;if(overwriteCount>30_000)fail();
    const seenOverwrites=new Set();
    const permissionOverwrites=channel.permissionOverwrites.map(overwrite=>{
      shape(overwrite,['id','type','allow','deny'],['id','type','allow','deny']);
      const overwriteId=id(overwrite.id),type=integer(overwrite.type,0,1);
      const key=`${type}:${overwriteId}`;
      if(seenOverwrites.has(key)||(type===0&&!roleIds.has(overwriteId)))fail();seenOverwrites.add(key);
      const allow=bits(overwrite.allow),deny=bits(overwrite.deny);
      if((BigInt(allow)&BigInt(deny))!==0n)fail();
      return {id:overwriteId,type,allow,deny};
    }).sort((a,b)=>a.type-b.type||a.id.localeCompare(b.id));
    const tags=channel.availableTags??[];
    if(!Array.isArray(tags)||tags.length>20)fail();
    const tagIds=new Set();
    const availableTags=tags.map(tag=>{
      shape(tag,['id','name','moderated','emojiId','emojiName'],['id','name']);
      const tagId=id(tag.id);if(tagIds.has(tagId))fail();tagIds.add(tagId);
      const emoji=reaction(tag.emojiId||tag.emojiName?{emojiId:tag.emojiId??null,emojiName:tag.emojiName??null}:null);
      return {id:tagId,name:text(tag.name,20,{min:1}),moderated:bool(tag.moderated??false),emojiId:emoji?.emojiId??null,emojiName:emoji?.emojiName??null};
    });
    const result={id:channelId,type:channel.type,name:text(channel.name,100,{min:1}),parentId:id(channel.parentId??null,true),
      position:integer(channel.position??0,0,10000),topic:text(channel.topic??null,4096,{nullable:true,multiline:true}),
      nsfw:bool(channel.nsfw??false),rateLimitPerUser:integer(channel.rateLimitPerUser??0,0,21600),
      bitrate:optionalNumber(channel.bitrate??null,8000,512000),userLimit:optionalNumber(channel.userLimit??null,0,10000),
      rtcRegion:text(channel.rtcRegion??null,100,{nullable:true,min:1}),videoQualityMode:optionalNumber(channel.videoQualityMode??null,1,2),
      defaultAutoArchiveDuration:optionalNumber(channel.defaultAutoArchiveDuration??null,60,10080),permissionOverwrites,
      availableTags,defaultReactionEmoji:reaction(channel.defaultReactionEmoji??null),defaultSortOrder:optionalNumber(channel.defaultSortOrder??null,0,1),
      defaultForumLayout:optionalNumber(channel.defaultForumLayout??null,0,2),defaultThreadRateLimitPerUser:integer(channel.defaultThreadRateLimitPerUser??0,0,21600)};
    if(result.type===4&&result.parentId!==null)fail();
    if(![15,16].includes(result.type)&&(result.availableTags.length||result.defaultReactionEmoji!==null||result.defaultSortOrder!==null||result.defaultForumLayout!==null||result.defaultThreadRateLimitPerUser!==0))fail();
    return result;
  }).sort((a,b)=>a.position-b.position||a.id.localeCompare(b.id));
  const byId=new Map(channels.map(channel=>[channel.id,channel]));
  for(const channel of channels) if(channel.parentId!==null&&byId.get(channel.parentId)?.type!==4)fail();
  if(guild.afkChannelId!==null&&![2,13].includes(byId.get(guild.afkChannelId)?.type))fail();
  if(guild.systemChannelId!==null&&![0,5].includes(byId.get(guild.systemChannelId)?.type))fail();
  return {version:SNAPSHOT_VERSION,guildId,capturedBy,createdAt,guild,roles,channels,
    warnings:uniqueText(value.warnings,100),excluded:uniqueText(value.excluded,100)};
}

export function snapshotSummary(snapshot) {
  const value=validateSnapshot(snapshot);
  return {roles:value.roles.length,channels:value.channels.length,
    overwrites:value.channels.reduce((count,channel)=>count+channel.permissionOverwrites.length,0),
    managedRoles:value.roles.filter(role=>role.managed).length,warnings:value.warnings.length,
    excluded:value.excluded.length,createdAt:value.createdAt};
}
