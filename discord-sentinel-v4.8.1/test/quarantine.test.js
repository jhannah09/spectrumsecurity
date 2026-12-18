import test from 'node:test';
import assert from 'node:assert/strict';
import {ChannelType,PermissionFlagsBits as P} from 'discord.js';
import {setupQuarantine,quarantineMember,releaseQuarantine,protectQuarantineChannel,reconcileQuarantines} from '../src/security/quarantine.js';

const ids={guild:'123456789012345678',owner:'223456789012345678',bot:'323456789012345678',user:'423456789012345678',
  verified:'523456789012345678',unverified:'623456789012345678',q:'723456789012345678',info:'823456789012345678',
  general:'923456789012345678',other:'133456789012345679',extra:'233456789012345679'};
const allBits=Object.values(P).reduce((bits,value)=>bits|value,0n);
const parse=value=>typeof value==='string'?JSON.parse(value):value;
const bitfield=value=>({bitfield:BigInt(value),has:permission=>Array.isArray(permission)?permission.every(item=>(BigInt(value)&item)===item):(BigInt(value)&permission)===permission});

function fixture({configured=true}={}) {
  const calls=[],events=[],cases=new Map(),state={now:1_800_000_000_000,memberJoined:1_799_000_000_000,
    failChannel:null,failRoleAdd:null,failRoleRemove:null,afterRoleAdd:null,memberAbsent:false,memberOverride:false};
  const settings={guild_id:ids.guild,enabled:1,unverified_role_id:ids.unverified,verified_role_id:ids.verified,
    verification_channel_id:'333456789012345679',quarantine_role_id:configured?ids.q:null,
    quarantine_channel_id:configured?ids.info:null,quarantine_enabled:configured?1:0};
  const guild={id:ids.guild,ownerId:ids.owner,client:{user:{id:ids.bot}},fetch:async()=>guild};
  const roles=new Map();
  const addRole=(id,permissions=0n,extra={})=>{
    const role={id,name:id,guild,permissions:bitfield(permissions),managed:false,editable:true,position:5,...extra};
    roles.set(id,role);return role;
  };
  const everyone=addRole(ids.guild,P.ViewChannel|P.SendMessages,{name:'@everyone',position:0,editable:false});
  addRole(ids.verified,P.ViewChannel|P.SendMessages);addRole(ids.unverified);
  if(configured)addRole(ids.q);
  const assigned=new Set([ids.verified]);
  const me={id:ids.bot,permissions:{has:()=>true},roles:{highest:{position:100}}};
  const makeMember=()=>{
    const cache=new Map([[ids.guild,roles.get(ids.guild)],...[...assigned].filter(id=>roles.has(id)).map(id=>[id,roles.get(id)])]);
    const highest=[...cache.values()].sort((a,b)=>b.position-a.position)[0];
    return {id:ids.user,guild,user:{id:ids.user,bot:false},joinedTimestamp:state.memberJoined,manageable:highest.position<100,
      permissions:bitfield([...cache.values()].reduce((bits,role)=>bits|role.permissions.bitfield,0n)),
      roles:{cache,highest:{position:highest.position,comparePositionTo:role=>highest.position-role.position},
        add:async(id)=>{
          calls.push(`add:${id}`);if(state.failRoleAdd===id)throw new Error('Role add failed');assigned.add(id);state.afterRoleAdd?.(id);return makeMember();
        },
        remove:async(id)=>{calls.push(`remove:${id}`);if(state.failRoleRemove===id)throw new Error('Role remove failed');assigned.delete(id);return makeMember();}}};
  };
  guild.members={fetchMe:async args=>{assert.equal(args.force,true);return me;},fetch:async args=>{
    assert.equal(args.force,true);if(state.memberAbsent)throw Object.assign(new Error('Unknown member'),{code:10007});return makeMember();
  }};
  guild.roles={everyone,cache:roles,fetch:async id=>id?roles.get(id):roles,
    create:async options=>{calls.push('role:create');assert.deepEqual(options.permissions,[]);return addRole(ids.q);}};
  const channels=new Map();
  function overwrite(value) {return {id:value.id,type:value.type??0,allow:bitfield((value.allow||[]).reduce?.((mask,bit)=>mask|bit,0n)??value.allow??0n),
    deny:bitfield((value.deny||[]).reduce?.((mask,bit)=>mask|bit,0n)??value.deny??0n)};}
  const makeChannel=(id,initial=[])=>{
    const cache=new Map(initial.map(value=>[value.id,overwrite(value)]));
    const channel={id,name:id,guild,guildId:guild.id,type:ChannelType.GuildText,isThread:()=>false,
      permissionOverwrites:{cache,
        edit:async(roleId,options)=>{
          calls.push(`overwrite:${id}`);if(state.failChannel===id)throw new Error('Channel overwrite failed');
          let allow=(cache.get(roleId)?.allow.bitfield||0n)&~allBits,deny=(cache.get(roleId)?.deny.bitfield||0n)&~allBits;
          for(const [name,value] of Object.entries(options)) {
            if(value===true)allow|=P[name];if(value===false)deny|=P[name];
          }
          cache.set(roleId,{id:roleId,type:0,allow:bitfield(allow),deny:bitfield(deny)});
        },
        set:async(values)=>{calls.push(`overwrites:set:${id}`);cache.clear();for(const value of values)cache.set(value.id,overwrite(value));}},
      permissionsFor:subject=>{
        if(subject===me)return {has:()=>true};
        const member=subject===everyone?{id:ids.guild,roles:{cache:new Map([[ids.guild,everyone]])}}:subject;
        const memberRoles=member.roles?.cache||new Map([[ids.guild,everyone]]);
        let permissions=[...memberRoles.values()].reduce((bits,role)=>bits|role.permissions.bitfield,0n);
        if((permissions&P.Administrator)!==0n)return {has:()=>true};
        const base=cache.get(ids.guild);if(base)permissions=(permissions&~base.deny.bitfield)|base.allow.bitfield;
        let denied=0n,allowed=0n;
        for(const [roleId] of memberRoles)if(roleId!==ids.guild) {
          const value=cache.get(roleId);if(value){denied|=value.deny.bitfield;allowed|=value.allow.bitfield;}
        }
        permissions=(permissions&~denied)|allowed;
        const personal=cache.get(member.id);if(personal?.type===1)permissions=(permissions&~personal.deny.bitfield)|personal.allow.bitfield;
        return bitfield(permissions);
      }};
    channels.set(id,channel);return channel;
  };
  const general=makeChannel(ids.general,[{id:ids.verified,allow:[P.ViewChannel]}]);
  const other=makeChannel(ids.other);
  const infoRules=()=>[
    {id:ids.guild,deny:[P.ViewChannel,P.SendMessages,P.Connect]},
    {id:ids.q,allow:[P.ViewChannel,P.ReadMessageHistory],deny:[P.SendMessages,P.Connect]},
    {id:ids.bot,allow:[P.ViewChannel,P.SendMessages]},{id:ids.owner,allow:[P.ViewChannel,P.SendMessages]}];
  if(configured)makeChannel(ids.info,infoRules());
  guild.channels={cache:channels,fetch:async(id,options)=>{if(!id)return channels;assert.equal(typeof id,'string');assert.equal(options.force,true);return channels.get(id);},
    create:async options=>{calls.push('channel:create');return makeChannel(ids.info,options.permissionOverwrites);}};
  const db={execute:async(sql,params)=>{
    const text=sql.replace(/\s+/g,' ').trim();
    if(text.startsWith('SELECT * FROM guild_security'))return [[{...settings}]];
    if(text.startsWith('SELECT * FROM quarantined_members'))return [[cases.get(`${params[0]}:${params[1]}`)].filter(Boolean)];
    if(text.startsWith('SELECT details FROM security_events'))return [[...events].reverse().filter(event=>event.type==='quarantine_setup_progress').slice(0,1).map(event=>({details:JSON.stringify(event.details)}))];
    if(text.startsWith('INSERT INTO security_events')) {
      calls.push(`audit:${params[2]}`);events.push({type:params[2],details:parse(params[3])});return [{affectedRows:1}];
    }
    if(text.startsWith('UPDATE guild_security SET quarantine_enabled=0')) {settings.quarantine_enabled=0;return [{affectedRows:1}];}
    if(text.startsWith('UPDATE guild_security SET quarantine_enabled=?')) {settings.quarantine_enabled=params[0];return [{affectedRows:1}];}
    if(text.startsWith('UPDATE guild_security SET quarantine_role_id=?')) {settings.quarantine_role_id=params[0];return [{affectedRows:1}];}
    if(text.startsWith('UPDATE guild_security SET quarantine_channel_id=?')) {settings.quarantine_channel_id=params[0];return [{affectedRows:1}];}
    if(text.startsWith('INSERT INTO quarantined_members')) {
      const [guild_id,user_id,case_id,status,role_id,member_joined_ms,saved_roles,journal,source,created_ms,updated_ms]=params;
      if(state.failCaseAfterRestoreOnce&&parse(journal).at(-1)?.kind==='restore_ordinary'&&parse(journal).at(-1)?.status==='applied') {
        state.failCaseAfterRestoreOnce=false;throw new Error('Case commit acknowledgement lost after role grant');
      }
      calls.push(`case:${status}`);cases.set(`${guild_id}:${user_id}`,{guild_id,user_id,case_id,status,role_id,member_joined_ms,saved_roles,journal,source,created_ms,updated_ms});return [{affectedRows:1}];
    }
    if(text.startsWith('DELETE FROM captcha_sessions')) {calls.push('captcha:delete');return [{affectedRows:1}];}
    if(text.startsWith('SELECT q.guild_id,q.user_id'))return [[...cases.values()].filter(row=>row.status!=='released'&&settings.quarantine_enabled)
      .sort((a,b)=>a.updated_ms-b.updated_ms).slice(0,params[0]).map(row=>({guild_id:row.guild_id,user_id:row.user_id}))];
    if(text.startsWith('UPDATE quarantined_members SET status=')) {
      const row=cases.get(`${params[1]}:${params[2]}`);if(row){row.status='review';row.updated_ms=params[0];}return [{affectedRows:row?1:0}];
    }
    throw new Error(`Unhandled query: ${text}`);
  }};
  const services={now:()=>state.now,getPool:()=>db,withGuildLock:async(guildId,job,{priority})=>{
    assert.equal(guildId,ids.guild);assert.ok([10,80].includes(priority));calls.push(`lock:${priority}`);return job(db);
  }};
  const setup=()=>setupQuarantine(guild,ids.owner,null,services);
  const quarantine=(options={})=>quarantineMember(guild,ids.user,{actorId:ids.owner,services,...options});
  const release=(options={})=>releaseQuarantine(guild,ids.user,{actorId:ids.owner,services,...options});
  const saved=()=>cases.get(`${ids.guild}:${ids.user}`);
  return {guild,roles,channels,general,other,assigned,state,settings,db,services,calls,events,cases,makeMember,addRole,makeChannel,setup,quarantine,release,saved,me};
}

test('setup creates private empty-role infrastructure and releases locks between channel protections',async()=>{
  const f=fixture({configured:false});const result=await f.setup();
  assert.equal(result.enabled,true);assert.equal(f.settings.quarantine_enabled,1);
  assert.equal(f.roles.get(ids.q).permissions.bitfield,0n);
  assert.equal(f.channels.get(ids.info).permissionsFor(f.roles.get(ids.guild)).has(P.ViewChannel),false);
  assert.ok(f.calls.indexOf('audit:quarantine_setup_progress')<f.calls.indexOf('role:create'));
  assert.ok(f.calls.filter(call=>call==='lock:10').length>=4);
  assert.equal(f.calls.filter(call=>call==='role:create').length,1);assert.equal(f.calls.filter(call=>call==='channel:create').length,1);
  await f.setup();assert.equal(f.calls.filter(call=>call==='role:create').length,1);
});

test('partial protection remains disabled and reruns using saved IDs without name adoption',async()=>{
  const f=fixture({configured:false});f.state.failChannel=ids.general;
  const partial=await f.setup();assert.equal(partial.enabled,false);assert.equal(f.settings.quarantine_enabled,0);assert.ok(partial.errors.length);
  f.state.failChannel=null;assert.equal((await f.setup()).enabled,true);
  assert.equal(f.calls.filter(call=>call==='role:create').length,1);
});

test('uncertain setup creation is not blindly retried or adopted by role name',async()=>{
  const f=fixture({configured:false});f.guild.roles.create=async()=>{f.calls.push('role:create');f.addRole(ids.q);throw new Error('Network lost after request');};
  await assert.rejects(f.setup(),/Network lost/);await assert.rejects(f.setup(),/uncertain outcome/);
  assert.equal(f.calls.filter(call=>call==='role:create').length,1);
});

test('setup refuses owner mismatch, nonempty tag roles and @everyone Administrator',async()=>{
  for(const change of [f=>{f.guild.ownerId='other';},f=>{f.roles.get(ids.q).permissions=bitfield(P.ManageRoles);},
    f=>{f.roles.get(ids.guild).permissions=bitfield(P.Administrator);}]) {
    const f=fixture();change(f);await assert.rejects(f.setup());assert.equal(f.calls.filter(call=>call.startsWith('overwrite:')).length,0);
  }
});

test('containment journals before API, removes Verified and other removable roles, and confirms isolation',async()=>{
  const f=fixture();await f.setup();f.addRole(ids.extra,P.ViewChannel);f.assigned.add(ids.extra);f.calls.length=0;
  const result=await f.quarantine();assert.equal(result.status,'active');assert.deepEqual([...f.assigned],[ids.q]);
  assert.ok(f.calls.indexOf('case:applying')<f.calls.indexOf(`add:${ids.q}`));
  assert.ok(f.calls.indexOf('captcha:delete')<f.calls.indexOf(`add:${ids.q}`));
  assert.equal(parse(f.saved().saved_roles).length,2);
  assert.ok(parse(f.saved().journal).every(entry=>entry.status==='applied'));
  const audits=f.events.length,calls=f.calls.length;
  assert.equal((await f.quarantine({source:'reconcile',actorId:null})).unchanged,true);
  assert.equal(f.events.length,audits);assert.ok(!f.calls.slice(calls).some(call=>call.startsWith('add:')||call.startsWith('remove:')));
});

test('a fresh per-member overwrite or managed-role allow is reported as degraded containment',async()=>{
  for(const change of [
    f=>{f.general.permissionOverwrites.cache.set(ids.user,{id:ids.user,type:1,allow:bitfield(P.ViewChannel),deny:bitfield(0n)});},
    f=>{f.addRole(ids.extra,0n,{managed:true});f.assigned.add(ids.extra);
      f.general.permissionOverwrites.cache.set(ids.extra,{id:ids.extra,type:0,allow:bitfield(P.ViewChannel),deny:bitfield(0n)});}
  ]) {
    const f=fixture();await f.setup();change(f);const result=await f.quarantine();assert.equal(result.status,'review');
    assert.ok(result.errors.some(error=>error.includes('bypasses isolation')));
  }
});

test('dangerous managed privileges and hierarchy conflicts never claim active isolation',async()=>{
  for(const role of [{managed:true,permissions:P.Administrator,position:5},{managed:false,permissions:0n,position:110}]) {
    const f=fixture();await f.setup();const {permissions,...options}=role;f.addRole(ids.extra,permissions,options);f.assigned.add(ids.extra);
    const result=await f.quarantine();assert.equal(result.status,'review');assert.ok(result.errors.length);
  }
});

test('tag assignment drift removes an unsafe newly-added tag instead of granting powers',async()=>{
  const f=fixture();await f.setup();f.state.afterRoleAdd=id=>{if(id===ids.q)f.roles.get(ids.q).permissions=bitfield(P.Administrator);};
  const result=await f.quarantine();assert.equal(result.status,'review');assert.ok(!f.assigned.has(ids.q));
  assert.ok(f.calls.includes(`remove:${ids.q}`));
});

test('dangerous quarantine ACL grants block assignment even when guild permissions are empty',async()=>{
  const f=fixture();await f.setup();
  f.channels.get(ids.info).permissionOverwrites.cache.set(ids.q,{id:ids.q,type:0,allow:bitfield(P.ViewChannel|P.ManageChannels),deny:bitfield(0n)});
  const result=await f.quarantine();assert.equal(result.status,'review');assert.ok(!f.calls.includes(`add:${ids.q}`));
});

test('newly unsafe tag ACLs are removed after assignment even while guild permissions remain zero',async()=>{
  const f=fixture();await f.setup();f.state.afterRoleAdd=id=>{
    if(id===ids.q)f.channels.get(ids.info).permissionOverwrites.cache.set(ids.q,
      {id:ids.q,type:0,allow:bitfield(P.ViewChannel|P.ManageChannels),deny:bitfield(0n)});
  };
  const result=await f.quarantine();assert.equal(result.status,'review');assert.ok(!f.assigned.has(ids.q));
  assert.equal(f.roles.get(ids.q).permissions.bitfield,0n);assert.ok(f.calls.includes(`remove:${ids.q}`));
});

test('failed role changes leave a persistent review case and do not restore privileges',async()=>{
  const f=fixture();await f.setup();f.state.failRoleRemove=ids.verified;
  const result=await f.quarantine();assert.equal(result.status,'review');assert.equal(f.saved().status,'review');
  assert.ok(f.assigned.has(ids.q));assert.ok(parse(f.saved().journal).some(entry=>entry.status==='review'));
});

test('all editable access roles are journaled even above the former 25 role cap',async()=>{
  const f=fixture();await f.setup();
  for(let i=0;i<26;i++){const id=String(433456789012345679n+BigInt(i));f.addRole(id);f.assigned.add(id);}
  const before=f.calls.length,result=await f.quarantine();assert.equal(result.status,'active');
  const removed=f.calls.slice(before).filter(call=>call.startsWith('remove:'));
  assert.ok(removed.length>=26);
  assert.deepEqual([...f.assigned],[ids.q]);
  assert.equal(JSON.parse(f.saved().saved_roles).length,removed.length);
});

test('active bypass reconciliation removes newly-granted access without expanding saved restoration authority',async()=>{
  const f=fixture();await f.setup();await f.quarantine();const original=f.saved().saved_roles;
  f.addRole(ids.extra,P.ViewChannel);f.assigned.add(ids.extra);f.assigned.delete(ids.q);
  const client={guilds:{fetch:async()=>f.guild}};
  const result=await reconcileQuarantines(client,{limit:10,services:f.services});assert.equal(result[0].status,'active');
  assert.deepEqual([...f.assigned],[ids.q]);assert.equal(f.saved().saved_roles,original);
});

test('leave/rejoin reapplication retains original roles and membership binding for owner release',async()=>{
  const f=fixture();await f.setup();await f.quarantine();const original=f.saved().saved_roles,originalJoined=f.saved().member_joined_ms;
  f.state.memberJoined+=5000;f.assigned.clear();f.addRole(ids.extra,P.ViewChannel);f.assigned.add(ids.extra);
  assert.equal((await f.quarantine({source:'rejoin',actorId:null})).status,'active');
  assert.equal(f.saved().saved_roles,original);assert.equal(f.saved().member_joined_ms,originalJoined);
  await assert.rejects(f.release({restoreRoles:true}),/Membership changed/);
});

test('default owner release adds Unverified before removing quarantine and restores no old roles',async()=>{
  const f=fixture();await f.setup();await f.quarantine();f.calls.length=0;
  const result=await f.release();assert.equal(result.status,'released');assert.deepEqual([...f.assigned],[ids.unverified]);
  assert.ok(f.calls.indexOf(`add:${ids.unverified}`)<f.calls.indexOf(`remove:${ids.q}`));
  assert.equal(f.saved().status,'released');assert.ok(!f.calls.includes(`add:${ids.verified}`));
});

test('optional owner restoration is limited to unchanged ordinary roles with safe channel grants',async()=>{
  const f=fixture();await f.setup();f.addRole(ids.extra,P.ManageRoles);f.assigned.add(ids.extra);
  await f.quarantine();const result=await f.release({restoreRoles:true});
  assert.equal(result.status,'released');assert.ok(f.assigned.has(ids.verified));assert.ok(!f.assigned.has(ids.extra));
  assert.ok(result.skipped.some(item=>item.roleId===ids.extra));
});

test('failed release remains review, keeps isolation and does not claim success',async()=>{
  const f=fixture();await f.setup();await f.quarantine();f.state.failRoleRemove=ids.q;
  await assert.rejects(f.release(),/release needs review/);assert.equal(f.saved().status,'review');assert.ok(f.assigned.has(ids.q));
});

test('a successful ordinary grant with a lost database acknowledgement is compensated before returning review',async()=>{
  const f=fixture();await f.setup();await f.quarantine();f.state.failCaseAfterRestoreOnce=true;
  await assert.rejects(f.release({restoreRoles:true}),/release needs review/);
  assert.ok(f.calls.includes(`add:${ids.verified}`));assert.ok(f.calls.includes(`remove:${ids.verified}`));
  assert.ok(!f.assigned.has(ids.verified));assert.ok(f.assigned.has(ids.q));assert.equal(f.saved().status,'review');
  assert.equal(f.general.permissionsFor(f.makeMember()).has(P.ViewChannel),false);
});

test('a supplied connection avoids nested locks and only the owner can release',async()=>{
  const f=fixture();await f.setup();const services={...f.services,withGuildLock:()=>{throw new Error('Nested lock');}};
  assert.equal((await quarantineMember(f.guild,ids.user,{actorId:ids.owner,db:f.db,services})).status,'active');
  await assert.rejects(releaseQuarantine(f.guild,ids.user,{actorId:'not-owner',db:f.db,services}),/current server owner/);
});

test('protection plans persist before a single-target overwrite and skip the information channel',async()=>{
  const f=fixture();const start=f.calls.length;
  assert.equal(await protectQuarantineChannel(f.general,f.settings,{db:f.db,services:f.services}),'protected');
  const calls=f.calls.slice(start);assert.ok(calls.indexOf('audit:quarantine_channel_planned')<calls.indexOf(`overwrite:${ids.general}`));
  assert.equal(await protectQuarantineChannel(f.channels.get(ids.info),f.settings,{db:f.db,services:f.services}),'skipped');
});

test('quarantine state changes reach dedicated logs after persistence and delivery failures cannot undo them',async()=>{
  const f=fixture(),notifications=[];await f.setup();
  f.services.sendSecurityAlert=async(guild,category,content)=>{
    assert.equal(category,'quarantine');assert.equal(guild.id,ids.guild);
    assert.ok(['active','released'].includes(f.saved().status));notifications.push(content);return {queued:true};
  };
  assert.equal((await f.quarantine()).status,'active');assert.equal((await f.release()).status,'released');
  assert.equal(notifications.length,2);assert.match(notifications[0],/status active/);assert.match(notifications[1],/status released/);
  const g=fixture();await g.setup();g.services.sendSecurityAlert=async()=>{throw new Error('Log delivery unavailable');};
  assert.equal((await g.quarantine()).status,'active');assert.equal(g.saved().status,'active');
});
