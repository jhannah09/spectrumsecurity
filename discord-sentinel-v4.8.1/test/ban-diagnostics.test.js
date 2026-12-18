import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {inspectAttackerBan} from '../src/discord/ban-diagnostics.js';

const gid='123456789012345678',bot='223456789012345678',owner='323456789012345678',actor='423456789012345678';
const iid='11111111-1111-4111-8111-111111111111',other='523456789012345678',now=1_800_000_000_000;
function fixture() {
  const calls=[],state={rows:[],canBan:true,below:true,bannable:true,bot:true,memberError:null,dbError:null};
  const me={id:bot,permissions:{has:permission=>{assert.equal(permission,P.BanMembers);return state.canBan;}},roles:{highest:{id:'sentinel-role'}}};
  const member={id:actor,user:{get bot(){return state.bot;}},guild:{id:gid},
    roles:{highest:{comparePositionTo:role=>{assert.equal(role,me.roles.highest);return state.below?-1:1;}}},get bannable(){return state.bannable;}};
  const guild={id:gid,ownerId:owner,client:{user:{id:bot}},fetch:async()=>{calls.push('guild');return guild;},
    roles:{fetch:async()=>calls.push('roles')},members:{fetchMe:async options=>{assert.deepEqual(options,{force:true});calls.push('me');return me;},
      fetch:async options=>{assert.deepEqual(options,{user:actor,force:true});calls.push('member');if(state.memberError)throw state.memberError;return member;}}};
  const db={execute:async(sql,args)=>{calls.push({sql,args});assert.match(sql,/^SELECT /);if(state.dbError)throw state.dbError;return [state.rows];}};
  const incident={id:iid,guild_id:gid,actor_id:actor,created_ms:String(now)};
  const refusal=(error,patch={})=>({guild_id:gid,actor_id:actor,event_type:'attacking_bot_ban_needs_review',created_ms:String(now+10),
    details:JSON.stringify({incidentId:iid,actionId:null,error}),...patch});
  return {calls,state,me,member,guild,db,incident,refusal,run:()=>inspectAttackerBan(guild,incident,db)};
}

test('exact guild/actor/incident refusal remains visible even without a ban action row',async()=>{
  const f=fixture();f.state.rows=[f.refusal('Attacking account is not bannable below Spectrum Security in the role hierarchy')];
  const output=await f.run();assert.match(output,/Last recorded ban refusal:.*hierarchy/);
  assert.match(output,/Ban Members: YES/);assert.match(output,/Spectrum Security role above account: YES/);assert.match(output,/SDK bannable: YES/);
  assert.match(output,/does not confirm a prior ban/);
  const query=f.calls[0];assert.match(query.sql,/JSON_UNQUOTE\(JSON_EXTRACT\(details,'\$\.incidentId'\)\)=\?/);
  assert.match(query.sql,/LIMIT 3/);assert.match(query.sql,/created_at>=FROM_UNIXTIME\(\?\)/);
  assert.deepEqual(query.args,[gid,actor,iid,(now-5000)/1000]);
  assert.deepEqual(f.calls.slice(1),['guild','roles','me','member']);
});

test('current missing permission and hierarchy blockers are shown independently',async()=>{
  const f=fixture();f.state.canBan=false;f.state.below=false;f.state.bannable=false;
  const output=await f.run();assert.match(output,/Ban Members: NO/);assert.match(output,/Spectrum Security role above account: NO/);
  assert.match(output,/SDK bannable: NO/);assert.match(output,/No recorded ban refusal/);
});

test('foreign guild, actor, incident, event type and stale refusal rows never leak into output',async()=>{
  for(const patch of [{guild_id:other},{actor_id:other},{event_type:'other'},
    {details:JSON.stringify({incidentId:'22222222-2222-4222-8222-222222222222',error:'foreign-private-marker'})},
    {created_ms:String(now-5001)}]) {
    const f=fixture();f.state.rows=[f.refusal('foreign-private-marker',patch)];
    assert.doesNotMatch(await f.run(),/foreign-private-marker/);
  }
});

test('cohort findings and invalid or conflicting identity return without database or REST calls',async()=>{
  for(const patch of [{actor_id:null},{guild_id:other},{guildId:other},{actorId:other},{actor_id:'invalid'},{id:'invalid'}]) {
    const f=fixture();Object.assign(f.incident,patch);const output=await f.run();
    assert.match(output,/do not identify|identity/);assert.deepEqual(f.calls,[]);
  }
});

test('missing member is not represented as a confirmed ban or readiness success',async()=>{
  const f=fixture();f.state.memberError=Object.assign(new Error('Unknown Member'),{code:10007});
  const output=await f.run();assert.match(output,/not a current member/);assert.match(output,/may have left, been kicked or been banned/);
  assert.doesNotMatch(output,/SDK bannable: YES|ban (?:was )?applied/);
});

test('journal failure still reports current readiness and fresh lookup failure never falls back to cached readiness',async()=>{
  const f=fixture();f.state.dbError=new Error('Database unavailable');
  assert.match(await f.run(),/Previous ban-refusal lookup unavailable: Database unavailable[\s\S]*Ban Members: YES/);
  const g=fixture();g.guild.fetch=async()=>{throw new Error('Discord unavailable');};
  const output=await g.run();assert.match(output,/Current ban readiness unavailable: Discord unavailable/);
  assert.doesNotMatch(output,/Ban Members: YES|SDK bannable: YES/);
});

test('stored errors and lookup failures redact secrets, suppress line injection and bound the result',async()=>{
  const old=process.env.DISCORD_TOKEN;process.env.DISCORD_TOKEN='private-diagnostic-token';
  try {
    const f=fixture();f.state.rows=Array.from({length:3},(_,i)=>f.refusal(`private-diagnostic-token\nrefusal-${i} `+'X'.repeat(1000)));
    f.state.memberError=new Error('private-diagnostic-token');
    const output=await f.run();assert.doesNotMatch(output,/private-diagnostic-token/);assert.match(output,/\[REDACTED\]/);
    assert.ok(output.length<=1000);assert.doesNotMatch(output,/\nrefusal-/);
  } finally {if(old===undefined)delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=old;}
});

test('owner and Spectrum Security exclusions and ordinary user-account type are displayed without changing state',async()=>{
  const f=fixture();f.guild.ownerId=actor;f.state.bot=false;assert.match(await f.run(),/server owner: YES[\s\S]*Account type: user/);
  const g=fixture();g.guild.client.user.id=actor;g.me.id=actor;assert.match(await g.run(),/Spectrum Security itself: YES/);
});

test('invalid incident timestamp omits the cutoff without dropping guild and incident scope',async()=>{
  const f=fixture();f.incident.created_ms='invalid';await f.run();
  const query=f.calls[0];assert.doesNotMatch(query.sql,/FROM_UNIXTIME/);assert.deepEqual(query.args,[gid,actor,iid]);
});
