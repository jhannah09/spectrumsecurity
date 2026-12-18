import test from 'node:test';
import assert from 'node:assert/strict';
import {AuditLogEvent,PermissionFlagsBits as P} from 'discord.js';
import {banMessageSpammer} from '../src/security/spam-ban.js';
import {evaluateSpamScore} from '../src/security/spam-score.js';
import {isExpectedSelfBan} from '../src/discord/bot-ban.js';

const gid='123456789012345678',botId='223456789012345678',ownerId='323456789012345678',actorId='423456789012345678';
const now=1_800_000_000_000;
const snowflake=(at,sequence=0)=>(((BigInt(at)-1420070400000n)<<22n)+BigInt(sequence)).toString();
function fixture() {
  const calls=[],data={now,cfg:{guild_id:gid,enabled:1,spam_enabled:1,spam_action:'ban',spam_threshold:5,spam_window_seconds:8,spam_score_threshold:60,spam_score_window_seconds:60},
    incident:null,action:null,commits:0,commitHook:null};
  const member={id:actorId,guild:{id:gid,ownerId},joinedTimestamp:now-86400_000,user:{bot:false},bannable:true,
    permissions:{has:()=>false},roles:{highest:{comparePositionTo:()=>-1}},
    ban:async options=>{calls.push({ban:options});return {id:actorId};}};
  const me={id:botId,permissions:{has:permission=>permission===P.BanMembers},roles:{highest:{position:100}}};
  const guild={id:gid,ownerId,client:{user:{id:botId}},fetch:async()=>{calls.push('guild:fresh');return guild;},
    roles:{fetch:async()=>{calls.push('roles:fresh');}},
    members:{fetchMe:async options=>{assert.equal(options.force,true);calls.push('me:fresh');return me;},
      fetch:async options=>{assert.deepEqual(options,{user:actorId,force:true});calls.push('member:fresh');return member;}},
    bans:{fetch:async options=>{assert.deepEqual(options,{user:actorId,force:true,cache:false});calls.push('ban:confirmed');return {user:{id:actorId}};}}};
  let before;
  const db={beginTransaction:async()=>{calls.push('begin');before={incident:structuredClone(data.incident),action:structuredClone(data.action)};},
    commit:async()=>{calls.push('commit');before=null;data.commits++;if(data.commitHook)await data.commitHook(data.commits);},
    rollback:async()=>{calls.push('rollback');if(before){data.incident=before.incident;data.action=before.action;before=null;}},
    execute:async(sql,args)=>{
      if(sql.startsWith('SELECT * FROM guild_security')) {assert.deepEqual(args,[gid]);calls.push('config:read');return [[structuredClone(data.cfg)]];}
      if(sql.startsWith('SELECT * FROM defense_incidents')) {
        assert.equal(args[0],gid);calls.push(sql.includes('scope_key')?'incident:scope':'incident:read');
        if(!data.incident)return [[]];
        if(sql.includes('scope_key')&&args[1]!==data.incident.scope_key)return [[]];
        if(!sql.includes('scope_key')&&args[1]!==data.incident.id)return [[]];
        return [[structuredClone(data.incident)]];
      }
      if(sql.includes('AS guild_count')) return [[{guild_count:1,actor_count:1}]];
      if(sql.startsWith('SELECT * FROM defense_bot_actions')) {assert.equal(args[0],gid);return [[data.action&&structuredClone(data.action)].filter(Boolean)];}
      if(sql.includes('INSERT INTO defense_incidents')) {
        calls.push('incident:insert');data.incident={id:args[0],guild_id:args[1],rule_id:args[2],actor_id:args[3],scope_key:args[4],mode:'enforce',
          evidence:args[5],created_ms:args[6],status:'open'};return [{affectedRows:1}];
      }
      if(sql.includes('INSERT INTO defense_bot_actions')) {
        calls.push('action:planned');data.action={id:args[0],incident_id:args[1],guild_id:args[2],actor_id:args[3],status:'planned',created_ms:args[4],updated_ms:args[5]};return [{affectedRows:1}];
      }
      if(sql.startsWith('INSERT INTO security_events')) {calls.push(`journal:${args[2]}`);return [{affectedRows:1}];}
      if(sql.startsWith("UPDATE defense_bot_actions SET status='review'")) {
        if(data.action&&['planned','running'].includes(data.action.status)){data.action.status='review';data.action.last_error=args[0];return [{affectedRows:1}];}
        return [{affectedRows:0}];
      }
      if(sql.startsWith('UPDATE defense_bot_actions SET status=?')) {
        if(data.action.status!==args[5])return [{affectedRows:0}];
        calls.push(`action:${args[0]}`);data.action.status=args[0];data.action.updated_ms=args[2];return [{affectedRows:1}];
      }
      throw new Error('Unexpected SQL: '+sql);
    }};
  const messageIds=Array.from({length:5},(_,index)=>snowflake(now-4000+index*1000,index));
  const evidence={actorId,membershipMs:member.joinedTimestamp,messageId:messageIds.at(-1),messageIds,count:5,windowSeconds:8,bursts:[{messageIds}],score:60,scoreThreshold:60,scoreWindowSeconds:60};
  const services={now:()=>data.now,defenseConfig:async()=>{throw new Error('Defense mode and ban_users must not authorize explicit spam bans');}};
  const run=()=>banMessageSpammer(guild,evidence,db,services);
  return {calls,data,member,me,guild,db,evidence,services,run};
}
const bans=f=>f.calls.filter(item=>item&&typeof item==='object'&&item.ban);

test('explicit spam ban authorizes ordinary nonstaff users without defense enforce or ban_users',async()=>{
  const f=fixture(),outcome=await f.run();
  assert.equal(outcome.status,'applied');assert.equal(outcome.incidentId,f.data.incident.id);assert.equal(outcome.actionId,f.data.action.id);
  assert.equal(f.data.incident.rule_id,'spam.message-rate');assert.equal(f.data.incident.mode,'enforce');
  assert.equal(JSON.parse(f.data.incident.evidence).count,5);assert.equal(bans(f).length,1);
  assert.equal(bans(f)[0].ban.deleteMessageSeconds,0);assert.match(outcome.message,/Attacking account banned/);
  assert.ok(f.calls.indexOf('journal:message_rate_ban_detected')<f.calls.findIndex(item=>item?.ban));
  assert.ok(f.calls.indexOf('action:running')<f.calls.findIndex(item=>item?.ban));
  assert.ok(f.calls.indexOf('ban:confirmed')<f.calls.indexOf('action:applied'));
});

test('explicit spam ban includes official bots even when their role permissions look like staff',async()=>{
  const f=fixture();f.member.user.bot=true;f.member.permissions.has=()=>true;
  assert.equal((await f.run()).status,'applied');assert.equal(bans(f).length,1);assert.equal(f.data.action.status,'applied');
});

test('disabled gate, spam monitor or nonban action never creates an incident or ban',async()=>{
  for(const change of [f=>{f.data.cfg.enabled=0;},f=>{f.data.cfg.enabled='0';},f=>{f.data.cfg.spam_enabled=0;},
    f=>{f.data.cfg.spam_action='timeout';},f=>{f.data.cfg.spam_action='log';}]) {
    const f=fixture();change(f);assert.equal((await f.run()).status,'disabled');assert.equal(bans(f).length,0);assert.equal(f.data.incident,null);
  }
});

test('fresh threshold and window changes invalidate older selected cohorts',async()=>{
  for(const change of [f=>{f.data.cfg.spam_threshold=6;},f=>{f.data.cfg.spam_window_seconds=4;},f=>{f.data.cfg.spam_threshold=NaN;}]) {
    const f=fixture();change(f);assert.notEqual((await f.run()).status,'applied');assert.equal(bans(f).length,0);assert.equal(f.data.incident,null);
  }
});

test('evidence rejects inflated counts, repeated IDs, missing trigger, malformed IDs and getters',async()=>{
  for(const change of [f=>{f.evidence.count=6;},f=>{f.evidence.messageIds[1]=f.evidence.messageIds[0];},
    f=>{f.evidence.messageId=snowflake(now,99);},f=>{f.evidence.messageIds[0]='fake-message';},
    f=>{f.evidence.messageIds[0]='9999999999999999999999';},f=>{f.evidence.extra='unexpected';},
    f=>{Object.defineProperty(f.evidence,'count',{get(){throw new Error('Getter invoked');}});},
    f=>{Object.defineProperty(f.evidence.messageIds,'0',{get(){throw new Error('Getter invoked');}});}
  ]) {const f=fixture();change(f);const outcome=await f.run();assert.equal(outcome.status,'blocked');assert.doesNotMatch(outcome.message,/Getter invoked/);assert.equal(bans(f).length,0);assert.equal(f.calls.length,0);}
});

test('message timestamps must fall in the current policy window and current membership',async()=>{
  for(const offset of [-8001,1]) {
    const f=fixture();f.evidence.messageIds[0]=snowflake(now+offset,99);
    assert.equal((await f.run()).status,'disabled');assert.equal(bans(f).length,0);
  }
  const f=fixture();f.evidence.membershipMs=now-3000;f.member.joinedTimestamp=f.evidence.membershipMs;
  assert.equal((await f.run()).status,'disabled');assert.equal(bans(f).length,0);
});

test('same-membership humans with staff permissions remain exempt',async()=>{
  for(const permission of ['ManageGuild','Administrator','ManageMessages']) {
    const f=fixture();f.member.permissions.has=value=>value===permission;
    assert.equal((await f.run()).status,'blocked');assert.equal(bans(f).length,0);assert.equal(f.data.incident,null);
  }
});

test('owner, Spectrum Security, changed membership, missing permission and hierarchy block a ban',async()=>{
  for(const change of [f=>{f.guild.ownerId=actorId;},f=>{f.guild.client.user.id=actorId;},f=>{f.member.joinedTimestamp++;},
    f=>{f.member.bannable=false;},f=>{f.member.roles.highest.comparePositionTo=()=>0;},f=>{f.me.permissions.has=()=>false;},
    f=>{f.guild.fetch=async()=>({...f.guild,id:ownerId});},f=>{f.member.user.bot=undefined;},f=>{f.me.id=ownerId;}
  ]) {const f=fixture();change(f);assert.equal((await f.run()).status,'blocked');assert.equal(bans(f).length,0);}
});

test('policy revocation, staff change or membership change after durable planning prevents the REST ban',async()=>{
  for(const change of [f=>{f.data.cfg.spam_action='log';},f=>{f.data.cfg.spam_threshold=6;},
    f=>{f.member.joinedTimestamp++;},f=>{f.member.permissions.has=()=>true;},f=>{f.data.now+=9000;},
    f=>{f.data.incident.status='resolved';}
  ]) {
    const f=fixture();f.data.commitHook=async number=>{if(number===2)change(f);};
    const result=await f.run();assert.equal(result.status,'review');assert.equal(bans(f).length,0);assert.equal(f.data.action.status,'review');
  }
});

test('failed evidence, incident, plan and running journals prevent unjournaled bans',async()=>{
  for(const stage of ['incident','evidence','plan','running']) {
    const f=fixture(),execute=f.db.execute;
    f.db.execute=async(sql,args)=>{
      if(stage==='incident'&&sql.includes('INSERT INTO defense_incidents')||stage==='evidence'&&sql.startsWith('INSERT INTO security_events')&&args[2]==='message_rate_ban_detected'||
        stage==='plan'&&sql.includes('INSERT INTO defense_bot_actions')||stage==='running'&&sql.startsWith('UPDATE defense_bot_actions SET status=?'))throw new Error('Database unavailable');
      return execute(sql,args);
    };
    assert.equal((await f.run()).status,'review');assert.equal(bans(f).length,0);
  }
});

test('persisted exact cohort prevents duplicate bans even across a new helper invocation',async()=>{
  const f=fixture();assert.equal((await f.run()).status,'applied');
  assert.equal((await f.run()).status,'applied');assert.equal(bans(f).length,1);
  assert.equal(f.calls.filter(item=>item==='incident:insert').length,1);
});

test('uncertain REST and ban confirmation outcomes require review and are not repeated',async()=>{
  for(const stage of ['ban','confirm','target']) {
    const f=fixture();
    if(stage==='ban')f.member.ban=async options=>{f.calls.push({ban:options});throw new Error('Discord response unknown');};
    if(stage==='confirm')f.guild.bans.fetch=async()=>{throw new Error('Confirmation response lost');};
    if(stage==='target')f.guild.bans.fetch=async()=>({user:{id:ownerId}});
    assert.equal((await f.run()).status,'review');assert.equal(f.data.action.status,'review');
    assert.equal((await f.run()).status,'review');assert.equal(bans(f).length,1);
  }
});

test('different evidence cannot reuse a same-membership uncertain incident to start another ban',async()=>{
  const f=fixture();f.member.ban=async options=>{f.calls.push({ban:options});throw new Error('Lost response');};
  assert.equal((await f.run()).status,'review');f.evidence.messageIds[0]=snowflake(now-4000,999);
  assert.equal((await f.run()).status,'review');assert.equal(bans(f).length,1);
});

test('an applied journal acknowledgement loss preserves durable proof and never replays the ban',async()=>{
  const f=fixture(),execute=f.db.execute;
  f.db.execute=async(sql,args)=>{const result=await execute(sql,args);if(sql.startsWith('UPDATE defense_bot_actions SET status=?')&&args[0]==='applied')throw new Error('Commit acknowledgement lost');return result;};
  assert.equal((await f.run()).status,'review');assert.equal(f.data.action.status,'applied');
  assert.equal((await f.run()).status,'applied');assert.equal(bans(f).length,1);
});

test('spam incident authorization does not exempt unrelated own-bot bans',async()=>{
  const actionId='11111111-1111-4111-8111-111111111111';
  const entry={id:snowflake(now),executorId:botId,targetId:actorId,action:AuditLogEvent.MemberBanAdd,createdTimestamp:now,reason:`Spectrum Security confirmed bot ban ${actionId}`};
  const event={id:`audit:${entry.id}`,guildId:gid,actorId:botId,targetId:actorId,kind:'member_ban',occurredAt:now,details:{selfExecutor:true,auditAction:AuditLogEvent.MemberBanAdd}};
  const row={id:actionId,guild_id:gid,actor_id:actorId,incident_guild_id:gid,incident_actor_id:actorId,rule_id:'spam.message-rate',mode:'enforce',status:'applied',updated_ms:now};
  const db={execute:async()=>[[row]]};
  assert.equal(await isExpectedSelfBan(event,entry,db),true);
  row.rule_id='spam.arbitrary';assert.equal(await isExpectedSelfBan(event,entry,db),false);
  row.rule_id='spam.message-rate';row.incident_actor_id=ownerId;assert.equal(await isExpectedSelfBan(event,entry,db),false);
});


test('caller-reported points cannot authorize a ban below the independently recomputed score',async()=>{
  const f=fixture();f.data.cfg.spam_score_threshold=100;f.evidence.scoreThreshold=100;f.evidence.score=600;
  const outcome=await f.run();assert.equal(outcome.status,'disabled');assert.equal(bans(f).length,0);assert.equal(f.data.incident,null);
});

test('two disjoint recent bursts satisfy the default score threshold independently of supplied points',async()=>{
  const f=fixture();f.data.cfg.spam_score_threshold=100;f.evidence.scoreThreshold=100;
  const second=Array.from({length:5},(_,index)=>snowflake(now-100+index,index+100));
  f.evidence.bursts.push({messageIds:second});f.evidence.messageIds=[...f.evidence.messageIds,...second];
  f.evidence.count=10;f.evidence.messageId=second.at(-1);f.evidence.score=0;
  const expected=evaluateSpamScore(f.evidence.bursts,{threshold:5,windowSeconds:8,scoreThreshold:100,scoreWindowSeconds:60},now,f.evidence.membershipMs);
  assert.equal((await f.run()).status,'applied');assert.equal(JSON.parse(f.data.incident.evidence).score,expected.score);
  assert.equal(JSON.parse(f.data.incident.evidence).scoreThreshold,100);assert.equal(bans(f).length,1);
});

test('fresh scoring policy revocation is checked after durable planning',async()=>{
  const f=fixture();f.data.commitHook=async number=>{if(number===2)f.data.cfg.spam_score_threshold=100;};
  assert.equal((await f.run()).status,'review');assert.equal(bans(f).length,0);assert.equal(f.data.action.status,'review');
});

test('a fresh cohort may replace a preflight-only incident after cooldown without changing its evidence',async()=>{
  const f=fixture();let reads=0;
  f.guild.roles.fetch=async()=>{f.calls.push('roles:fresh');if(++reads===2)throw new Error('Transient preflight lookup failure');};
  assert.equal((await f.run()).status,'review');assert.equal(f.data.action,null);
  const original=structuredClone(f.data.incident);f.data.now+=6000;
  const ids=Array.from({length:5},(_,index)=>snowflake(f.data.now-100+index,index+100));
  Object.assign(f.evidence,{messageIds:ids,messageId:ids.at(-1),bursts:[{messageIds:ids}],count:5});
  assert.equal((await f.run()).status,'applied');assert.notEqual(f.data.incident.id,original.id);
  assert.equal(JSON.parse(f.data.incident.evidence).previousIncidentId,original.id);
  assert.equal(original.status,'open');assert.equal(bans(f).length,1);
});

test('preflight-only fresh-cohort attempts honor cooldown and conservative response budgets',async()=>{
  for(const limited of ['cooldown','budget']) {
    const f=fixture();let reads=0;
    f.guild.roles.fetch=async()=>{if(++reads===2)throw new Error('Transient preflight lookup failure');};
    assert.equal((await f.run()).status,'review');const original=f.data.incident.id;
    if(limited==='budget'){
      f.data.now+=6000;const execute=f.db.execute;
      f.db.execute=async(sql,args)=>sql.includes('AS guild_count')?[[{guild_count:12,actor_count:1}]]:execute(sql,args);
    }
    const ids=Array.from({length:5},(_,index)=>snowflake(f.data.now-100+index,index+100));
    Object.assign(f.evidence,{messageIds:ids,messageId:ids.at(-1),bursts:[{messageIds:ids}],count:5});
    assert.equal((await f.run()).status,'review');assert.equal(f.data.incident.id,original);assert.equal(f.data.action,null);assert.equal(bans(f).length,0);
  }
});
