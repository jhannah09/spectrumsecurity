/** Bounded, content-free join evidence. One member contributes once per window. */
export class JoinCohort {
  constructor({maxGuilds=10_000,maxMembers=30_000,maxPerGuild=1000,retentionMs=60_000}={}) {
    for(const [name,value] of Object.entries({maxGuilds,maxMembers,maxPerGuild,retentionMs}))
      if(!Number.isSafeInteger(value)||value<1) throw new RangeError(`Invalid ${name}`);
    this.maxGuilds=maxGuilds;this.maxMembers=maxMembers;this.maxPerGuild=maxPerGuild;
    this.retentionMs=retentionMs;this.guilds=new Map();this.members=0;
  }
  prune(now=Date.now()) {
    for(const [guildId,members] of this.guilds) {
      for(const [memberId,event] of members) if(now-event.at>this.retentionMs) {
        members.delete(memberId);this.members--;
      }
      if(!members.size) this.guilds.delete(guildId);
    }
  }
  snapshot(guildId,windowSeconds,now=Date.now(),youngDays=3) {
    if(!Number.isInteger(windowSeconds)||windowSeconds<1||windowSeconds*1000>this.retentionMs)
      throw new RangeError('Invalid join window');
    let count=0,young=0;
    for(const event of this.guilds.get(guildId)?.values() || []) {
      if(event.at>now || event.at<now-windowSeconds*1000) continue;
      count++;
      if(event.createdAt!==null && event.at-event.createdAt<youngDays*86_400_000) young++;
    }
    return {joins:count,youngJoins:young,capacityExceeded:false};
  }
  record(member,windowSeconds,youngDays,now=Date.now()) {
    const at=member?.joinedTimestamp,createdAt=member?.user?.createdTimestamp;
    if(!member?.guild?.id || !member?.id || !Number.isSafeInteger(at) || at<=0 ||
      !Number.isSafeInteger(now) || at>now+30_000 || now-at>120_000)
      return {joins:0,youngJoins:0,invalid:true,capacityExceeded:false};
    let group=this.guilds.get(member.guild.id);
    const existing=group?.get(member.id);
    // Duplicate deliveries and a leave/rejoin by the same person do not inflate a cohort.
    if(existing && now-existing.at<=windowSeconds*1000)
      return {...this.snapshot(member.guild.id,windowSeconds,now,youngDays),duplicate:true};
    if(this.members>=this.maxMembers || this.guilds.size>=this.maxGuilds ||
      (group?.size||0)>=this.maxPerGuild) {
      this.prune(now);group=this.guilds.get(member.guild.id);
    }
    if((!group && this.guilds.size>=this.maxGuilds) || this.members>=this.maxMembers ||
      (group?.size||0)>=this.maxPerGuild) return {joins:0,youngJoins:0,capacityExceeded:true};
    if(!group) {group=new Map();this.guilds.set(member.guild.id,group);}
    if(group.has(member.id)) {group.delete(member.id);this.members--;}
    group.set(member.id,{at,createdAt:Number.isSafeInteger(createdAt)&&createdAt>0&&createdAt<=at?createdAt:null});
    this.members++;
    return this.snapshot(member.guild.id,windowSeconds,now,youngDays);
  }
}
