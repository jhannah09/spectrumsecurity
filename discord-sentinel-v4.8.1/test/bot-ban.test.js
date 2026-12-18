import test from 'node:test';
import assert from 'node:assert/strict';
import {AuditLogEvent,PermissionFlagsBits as P} from 'discord.js';
import {banAttackingBot,isExpectedSelfBan} from '../src/discord/bot-ban.js';
import {DEFAULT_POLICY,validatePolicy} from '../src/core/defense-policy.js';
import {defenseCommand,requireDefenseOwner,enforcementPermissionProblem} from '../src/discord/defense-commands.js';

const gid='123456789012345678',bot='223456789012345678',owner='323456789012345678',target='423456789012345678';
const iid='11111111-1111-4111-8111-111111111111',aid='22222222-2222-4222-8222-222222222222',now=1_800_000_000_000;
function fixture() {
  const calls=[],data={action:null,policy:{mode:'enforce',banAttackingBots:true,banUserAttackers:false},hold:true,
    incident:{id:iid,guild_id:gid,actor_id:target,rule_id:'nuke.actor-burst',mode:'enforce',status:'open'}};
  const member={id:target,guild:{id:gid},user:{bot:true},bannable:true,
    roles:{highest:{comparePositionTo:()=>-1}},ban:async options=>{calls.push({ban:options});return {id:target};}};
  const me={id:bot,permissions:{has:permission=>permission===P.BanMembers},roles:{highest:{position:50}}};
  const guild={id:gid,ownerId:owner,client:{user:{id:bot}},fetch:async()=>{calls.push('guild:fresh');return guild;},
    roles:{fetch:async()=>{calls.push('roles:fresh');}},members:{fetchMe:async()=>me,fetch:async options=>{assert.deepEqual(options,{user:target,force:true});return member;}},
    bans:{fetch:async options=>{calls.push('ban:confirmed');assert.deepEqual(options,{user:target,force:true,cache:false});return {user:{id:target}};}}};
  const db={beginTransaction:async()=>calls.push('begin'),commit:async()=>calls.push('commit'),rollback:async()=>calls.push('rollback'),
    execute:async(sql,args)=>{
      if(sql.startsWith('SELECT * FROM defense_bot_actions'))return [[data.action&&structuredClone(data.action)].filter(Boolean)];
      if(sql.startsWith('SELECT * FROM defense_incidents'))return [[structuredClone(data.incident)]];
      if(sql.includes('INSERT INTO defense_bot_actions')) {
        calls.push('action:planned');data.action={id:args[0],incident_id:args[1],guild_id:args[2],actor_id:args[3],status:'planned',created_ms:args[4],updated_ms:args[5]};return [{affectedRows:1}];
      }
      if(sql.startsWith('INSERT INTO security_events')) {calls.push(`journal:${args[2]}`);return [{affectedRows:1}];}
      if(sql.startsWith('UPDATE defense_bot_actions SET status=\'review\'')) {
        if(data.action&&['planned','running'].includes(data.action.status)){data.action.status='review';data.action.last_error=args[0];data.action.updated_ms=args[1];return [{affectedRows:1}];}
        return [{affectedRows:0}];
      }
      if(sql.startsWith('UPDATE defense_bot_actions SET status=?')) {
        assert.equal(args[3],gid);assert.equal(args[4],data.action.id);
        if(data.action.status!==args[5])return [{affectedRows:0}];
        data.action.status=args[0];data.action.updated_ms=args[2];calls.push(`action:${args[0]}`);return [{affectedRows:1}];
      }
      throw new Error('Unexpected SQL '+sql);
    }};
  const incident={id:iid,guildId:gid,actorId:target,kind:'nuke',ruleId:'nuke.actor-burst',mode:'enforce'};
  const services={now:()=>now,defenseConfig:async()=>({policy:data.policy,hold:data.hold})};
  const run=()=>banAttackingBot(guild,incident,db,services);
  return {calls,data,member,me,guild,db,incident,services,run};
}
const bans=f=>f.calls.filter(value=>typeof value==='object'&&value.ban);

test('bot bans require a strict boolean policy and are configured independently from detection thresholds',()=>{
  assert.equal(DEFAULT_POLICY.banAttackingBots,true);
  assert.equal(DEFAULT_POLICY.banUserAttackers,false);
  assert.equal(validatePolicy({banAttackingBots:false}).banAttackingBots,false);
  assert.equal(validatePolicy({banUserAttackers:true}).banUserAttackers,true);
  for(const field of ['banAttackingBots','banUserAttackers'])for(const value of ['true',1,null,undefined])assert.throws(()=>validatePolicy({[field]:value}),/boolean/);
  const commands=defenseCommand.toJSON();
  assert.equal(commands.options.find(row=>row.name==='settings').options.find(row=>row.name==='ban_bots').type,5);
  assert.equal(commands.options.find(row=>row.name==='settings').options.find(row=>row.name==='ban_users').type,5);
});

test('defense changes authorize freshly checked owner and reject transferred or foreign guild authority',async()=>{
  const interaction={guildId:gid,user:{id:owner},guild:{id:gid,ownerId:target,fetch:async()=>({id:gid,ownerId:owner})}};
  assert.equal((await requireDefenseOwner(interaction)).ownerId,owner);
  for(const fresh of [{id:gid,ownerId:target},{id:target,ownerId:owner},null]) {
    interaction.guild.fetch=async()=>fresh;
    await assert.rejects(requireDefenseOwner(interaction),error=>['OWNER_REQUIRED','GUILD_ID_MISMATCH'].includes(error.code));
  }
});

test('enabling attacking-bot bans requires Ban Members, while explicit roles-only mode remains available',()=>{
  const permitted=new Set([P.ViewAuditLog,P.ManageRoles]);
  const me={permissions:{has:value=>(Array.isArray(value)?value:[value]).every(bit=>permitted.has(bit))}};
  assert.match(enforcementPermissionProblem(me,{banAttackingBots:true}),/Ban Members/);
  assert.match(enforcementPermissionProblem(me,{banAttackingBots:false,banUserAttackers:true}),/Ban Members/);
  assert.equal(enforcementPermissionProblem(me,{banAttackingBots:false}),null);
  permitted.add(P.BanMembers);assert.equal(enforcementPermissionProblem(me,{banAttackingBots:true}),null);
  permitted.delete(P.ManageRoles);assert.match(enforcementPermissionProblem(me,{banAttackingBots:true}),/Manage Roles/);
});

test('confirmed attacking bot ban commits intent before REST and preserves message history',async()=>{
  const f=fixture(),outcome=await f.run(),result=outcome.message;
  assert.equal(outcome.status,'applied');assert.equal(outcome.actionId,f.data.action.id);
  assert.match(result,/Attacking bot banned/);assert.equal(f.data.action.status,'applied');assert.equal(bans(f).length,1);
  assert.equal(bans(f)[0].ban.deleteMessageSeconds,0);assert.equal(bans(f)[0].ban.reason,`Spectrum Security confirmed bot ban ${f.data.action.id}`);
  assert.ok(f.calls.indexOf('commit')<f.calls.findIndex(value=>typeof value==='object'));
  assert.ok(f.calls.indexOf('action:running')<f.calls.findIndex(value=>typeof value==='object'));
  assert.ok(f.calls.indexOf('ban:confirmed')<f.calls.indexOf('action:applied'));
  (await f.run()).message;assert.equal(bans(f).length,1);
});

test('cohort, guild-wide, wrong-guild, observe or unidentified findings cannot authorize a ban',async()=>{
  for(const mutate of [
    f=>{f.incident.ruleId='nuke.guild-burst';},f=>{f.incident.kind='raid';},f=>{f.incident.actorId=null;},
    f=>{f.incident.guildId=owner;},f=>{f.incident.mode='observe';},f=>{f.incident.id='invalid';}
  ]) {const f=fixture();mutate(f);assert.match((await f.run()).message,/not authorized/);assert.equal(bans(f).length,0);assert.equal(f.data.action,null);}
});

test('current mode, ban setting, hold and incident identity are rechecked before planning',async()=>{
  for(const mutate of [f=>{f.data.policy.mode='observe';},f=>{f.data.policy.banAttackingBots=false;},f=>{f.data.hold=false;},
    f=>{f.data.incident.actor_id=owner;},f=>{f.data.incident.status='resolved';},f=>{f.data.incident.rule_id='nuke.guild-burst';},
    f=>{f.data.incident.guild_id=owner;},f=>{f.data.incident.mode='observe';}
  ]) {const f=fixture();mutate(f);assert.match((await f.run()).message,/review/);assert.equal(bans(f).length,0);assert.equal(f.data.action,null);}
});

test('humans, owner, Spectrum Security, unbannable and higher-role members are never banned',async()=>{
  for(const mutate of [f=>{f.member.user.bot=false;},f=>{f.guild.ownerId=target;},f=>{f.guild.client.user.id=target;},
    f=>{f.me.id=target;},f=>{f.member.bannable=false;},f=>{f.member.roles.highest.comparePositionTo=()=>0;},
    f=>{f.member.roles.highest.comparePositionTo=()=>1;},f=>{f.me.permissions.has=()=>false;},
    f=>{f.member.guild.id=owner;},f=>{f.guild.fetch=async()=>({...f.guild,id:owner});}
  ]) {const f=fixture();mutate(f);assert.match((await f.run()).message,/review/);assert.equal(bans(f).length,0);}
});

test('nonbot attackers are not banned without explicit user-account opt-in',async()=>{
  const f=fixture();f.member.user.bot=false;
  const result=await f.run();
  assert.equal(result.status,'disabled');assert.match(result.message,/explicit ban_users opt-in/);
  assert.equal(bans(f).length,0);assert.equal(f.data.action,null);
});

test('explicit user-account policy can ban a corroborated nonbot executor without claiming automation detection',async()=>{
  const f=fixture();f.member.user.bot=false;f.data.policy.banUserAttackers=true;f.data.policy.banAttackingBots=false;
  const result=await f.run();
  assert.equal(result.status,'applied');assert.match(result.message,/Attacking account banned/);assert.doesNotMatch(result.message,/self.bot|automated|detected/i);
  assert.equal(bans(f).length,1);assert.equal(bans(f)[0].ban.deleteMessageSeconds,0);assert.equal(f.data.action.status,'applied');
});

test('user-account opt-in does not enable disabled bot bans or authorize unidentified account types',async()=>{
  for(const user of [{bot:true},{bot:undefined},{}]) {
    const f=fixture();f.data.policy.banAttackingBots=false;f.data.policy.banUserAttackers=true;f.member.user=user;
    const result=await f.run();assert.notEqual(result.status,'applied');assert.equal(bans(f).length,0);assert.equal(f.data.action,null);
  }
});

test('turning off user-account opt-in after planning prevents a stale account ban',async()=>{
  const f=fixture();f.member.user.bot=false;f.data.policy.banUserAttackers=true;
  const commit=f.db.commit;f.db.commit=async()=>{await commit();f.data.policy.banUserAttackers=false;};
  assert.equal((await f.run()).status,'review');assert.equal(bans(f).length,0);assert.equal(f.data.action.status,'review');
});

test('fresh policy or membership drift after planning prevents a REST ban',async()=>{
  for(const change of [f=>{f.data.policy.banAttackingBots=false;},f=>{f.member.user.bot=false;},f=>{f.member.bannable=false;},f=>{f.data.incident.status='resolved';}]) {
    const f=fixture(),commit=f.db.commit;
    f.db.commit=async()=>{await commit();change(f);};
    assert.match((await f.run()).message,/review/);assert.equal(bans(f).length,0);assert.equal(f.data.action.status,'review');
  }
});

test('journal failures before running cannot make an unjournaled REST request',async()=>{
  for(const stage of ['insert','commit','running']) {
    const f=fixture(),execute=f.db.execute;
    if(stage==='commit')f.db.commit=async()=>{throw new Error('Database acknowledgement lost');};
    else f.db.execute=async(sql,args)=>{
      if(stage==='insert'&&sql.includes('INSERT INTO defense_bot_actions')||stage==='running'&&sql.startsWith('UPDATE defense_bot_actions SET status=?'))throw new Error('Database unavailable');
      return execute(sql,args);
    };
    assert.match((await f.run()).message,/review/);assert.equal(bans(f).length,0);
  }
});

test('ambiguous REST or confirmation failures remain review and are never retried',async()=>{
  for(const stage of ['ban','confirm','target']) {
    const f=fixture();
    if(stage==='ban')f.member.ban=async()=>{f.calls.push({ban:{}});throw new Error('Discord response lost');};
    if(stage==='confirm')f.guild.bans.fetch=async()=>{throw new Error('Confirmation unavailable');};
    if(stage==='target')f.guild.bans.fetch=async()=>({user:{id:owner}});
    assert.match((await f.run()).message,/review/);assert.equal(f.data.action.status,'review');assert.equal(bans(f).length,1);
    assert.match((await f.run()).message,/no automatic retry/);assert.equal(bans(f).length,1);
  }
});

test('a lost applied acknowledgement never erases durable proof or repeats the ban',async()=>{
  const f=fixture(),execute=f.db.execute;
  f.db.execute=async(sql,args)=>{const result=await execute(sql,args);if(sql.startsWith('UPDATE defense_bot_actions SET status=?')&&args[0]==='applied')throw new Error('Applied acknowledgement lost');return result;};
  assert.match((await f.run()).message,/review/);assert.equal(f.data.action.status,'applied');assert.equal(bans(f).length,1);
  assert.match((await f.run()).message,/already confirmed/);assert.equal(bans(f).length,1);
});

test('running and review actions never auto-resume after a process restart',async()=>{
  for(const status of ['running','review']) {
    const f=fixture();f.data.action={id:aid,guild_id:gid,incident_id:iid,actor_id:target,status};
    assert.match((await f.run()).message,/no automatic retry/);assert.equal(bans(f).length,0);
  }
});

test('failed-ban replies and stored errors redact configured credentials',async()=>{
  const f=fixture(),previous=process.env.DISCORD_TOKEN;process.env.DISCORD_TOKEN='private-ban-test-token';
  f.member.ban=async()=>{throw new Error('Failure private-ban-test-token');};
  try {const result=(await f.run()).message;assert.ok(!result.includes('private-ban-test-token'));assert.ok(!f.data.action.last_error.includes('private-ban-test-token'));}
  finally {if(previous===undefined)delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=previous;}
});

function auditFixture() {
  const entry={id:'523456789012345678',executorId:bot,targetId:target,action:AuditLogEvent.MemberBanAdd,createdTimestamp:now,reason:`Spectrum Security confirmed bot ban ${aid}`};
  const event={id:`audit:${entry.id}`,guildId:gid,actorId:bot,targetId:target,kind:'member_ban',occurredAt:now,
    details:{selfExecutor:true,auditAction:AuditLogEvent.MemberBanAdd}};
  const row={id:aid,guild_id:gid,actor_id:target,incident_id:iid,incident_guild_id:gid,incident_actor_id:target,
    rule_id:'nuke.actor-burst',mode:'enforce',status:'running',updated_ms:now};
  const calls=[];const db={execute:async(sql,args)=>{calls.push({sql,args});return [[row]];}};
  return {entry,event,row,db,calls};
}
test('expected own-bot ban audit requires exact target, reason, identity and a recent durable row',async()=>{
  const f=auditFixture();assert.equal(await isExpectedSelfBan(f.event,f.entry,f.db),true);assert.equal(f.calls.length,1);
  assert.deepEqual(f.calls[0].args,[gid,aid,target,now-30000,now+30000]);
  f.row.status='applied';assert.equal(await isExpectedSelfBan(f.event,f.entry,f.db),true);
});
test('forged reason, executor, event identity, action or raw timestamp cannot exempt detection',async()=>{
  for(const mutate of [f=>{f.entry.reason='Spectrum Security confirmed bot ban forged';},f=>{f.entry.executorId=owner;},
    f=>{f.entry.targetId=owner;},f=>{f.event.id='audit:other';},f=>{f.event.details.selfExecutor=false;},
    f=>{f.entry.action=AuditLogEvent.MemberKick;},f=>{f.event.kind='member_kick';},f=>{f.entry.createdTimestamp++;}
  ]) {const f=auditFixture();mutate(f);assert.equal(await isExpectedSelfBan(f.event,f.entry,f.db),false);assert.equal(f.calls.length,0);}
});
test('wrong-guild, redirected, missing, stale, uncommitted or foreign incident rows cannot exempt detection',async()=>{
  for(const mutate of [f=>{f.row.guild_id=owner;},f=>{f.row.actor_id=owner;},f=>{f.row.incident_guild_id=owner;},
    f=>{f.row.incident_actor_id=owner;},f=>{f.row.id=iid;},f=>{f.row.status='planned';},f=>{f.row.status='review';},
    f=>{f.row.mode='observe';},f=>{f.row.rule_id='nuke.guild-burst';},f=>{f.row.updated_ms=now-30001;},
    f=>{f.row.updated_ms=NaN;},f=>{f.db.execute=async()=>[[]];}
  ]) {const f=auditFixture();mutate(f);assert.equal(await isExpectedSelfBan(f.event,f.entry,f.db),false);}
});

test('an owner-trusted account is not banned below its raised threshold, but is once it exceeds it',async()=>{
  const trustedPolicy=data=>({...data.policy,nukeScore:10,trustedNukeScore:100,trustedActorIds:[target]});
  const below=fixture();
  below.data.policy=trustedPolicy(below.data);below.incident.score=10;
  const refused=await below.run();
  assert.equal(refused.status,'blocked');
  assert.match(refused.message,/trusted/);
  assert.equal(bans(below).length,0);
  assert.ok(!below.calls.includes('action:planned'),'no ban intent may be journaled for a refused trusted account');

  // Unreadable or missing score evidence for a trusted account fails closed.
  const unknown=fixture();
  unknown.data.policy=trustedPolicy(unknown.data);
  assert.equal((await unknown.run()).status,'blocked');
  assert.equal(bans(unknown).length,0);

  const above=fixture();
  above.data.policy=trustedPolicy(above.data);above.incident.score=100;
  const banned=await above.run();
  assert.equal(banned.status,'applied');
  assert.equal(bans(above).length,1);

  // An account that is not on the list keeps the ordinary behavior.
  const ordinary=fixture();
  ordinary.data.policy={...ordinary.data.policy,trustedActorIds:['999999999999999999']};
  ordinary.incident.score=10;
  assert.equal((await ordinary.run()).status,'applied');
});
