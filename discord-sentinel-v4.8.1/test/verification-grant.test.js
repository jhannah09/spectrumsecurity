import test from 'node:test';
import assert from 'node:assert/strict';
import {grantVerifiedRoles,validateGateRoles,startChallenge} from '../src/discord/verification.js';
import {PermissionFlagsBits as P} from 'discord.js';
import {handleSecurityCommand} from '../src/discord/commands.js';

function fixture() {
  const roles=new Map(['u','v'].map(id=>[id,{id,managed:false,editable:true,permissions:{bitfield:0n}}]));
  const heldRoles=new Map([['u',roles.get('u')]]), changes=[];
  const member={id:'member',joinedTimestamp:1700000000000,user:{createdTimestamp:Date.now()-30*86400000},roles:{
    cache:heldRoles,
    async add(role){const id=role.id||role;changes.push(['add',id]);heldRoles.set(id,roles.get(id));},
    async remove(role){const id=role.id||role;changes.push(['remove',id]);heldRoles.delete(id);}
  }};
  let fetches=0,marked=0;
  const guild={id:'guild',roles:{fetch:async()=>roles},channels:{fetch:async()=>new Map()},members:{fetch:async options=>{
    assert.deepEqual(options,{user:'member',force:true});fetches++;return member;
  }}};
  let row={enabled:1,status:'granting',session_id:'sid',membership_ms:member.joinedTimestamp,
    unverified_role_id:'u',verified_role_id:'v',quarantine_role_id:null,min_account_age_days:0};
  let quarantineStatus=null;
  const db={execute:async(sql,args)=>{
    if(sql.includes('FROM quarantined_members')) {
      assert.deepEqual(args,['guild','member']);
      return quarantineStatus?[[{status:quarantineStatus}]]:[[]];
    }
    assert.match(sql,/s.status='granting'/);assert.deepEqual(args,['guild','member','sid']);
    return [[row]];
  }};
  const services={withGuildLock:async(id,fn)=>{assert.equal(id,guild.id);return fn(db);},
    verificationHold:async()=>false,markVerified:async()=>{marked++;},auditEvent:async()=>{}};
  return {guild,member,roles,changes,services,db,get row(){return row;},set row(v){row=v;},
    get quarantineStatus(){return quarantineStatus;},set quarantineStatus(value){quarantineStatus=value;},
    get fetches(){return fetches;},get marked(){return marked;}};
}

test('grant verifies the active membership and marks it only after role updates',async()=>{
  const f=fixture();
  await grantVerifiedRoles(f.guild,'member',{},'sid',f.services);
  assert.deepEqual(f.changes,[['add','v'],['remove','u']]);
  assert.equal(f.marked,1);assert.equal(f.fetches,2);
});
test('a security hold blocks grant before any Discord member mutation',async()=>{
  const f=fixture();f.services.verificationHold=async()=>true;
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/held/);
  assert.equal(f.fetches,0);assert.deepEqual(f.changes,[]);assert.equal(f.marked,0);
});
test('an absent or replaced session cannot grant roles',async()=>{
  const f=fixture();f.row=undefined;
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/no longer active/);
  assert.equal(f.fetches,0);assert.deepEqual(f.changes,[]);
});
test('a challenge from an earlier membership or pre-upgrade session fails closed',async()=>{
  for (const membership of [null,1699999999999]) {
    const f=fixture();f.row.membership_ms=membership;
    await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/Membership changed/);
    assert.deepEqual(f.changes,[]);assert.equal(f.marked,0);
  }
});
test('modified privileged gate role cannot be assigned',async()=>{
  const f=fixture();f.roles.get('v').permissions.bitfield=8n;
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/safe ordinary-access/);
  assert.deepEqual(f.changes,[]);
});
test('hold detected after role calls rolls back only the attempted Verified grant',async()=>{
  const f=fixture();let checks=0;f.services.verificationHold=async()=>++checks>1;
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/held/);
  assert.deepEqual(f.changes,[['add','v'],['remove','u'],['add','u'],['remove','v']]);
  assert.equal(f.marked,0);
});
test('failed database completion compensates role changes',async()=>{
  const f=fixture();f.services.markVerified=async()=>{throw new Error('database unavailable');};
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/database unavailable/);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.member.roles.cache.has('u'),true);
});
test('rejoining between API operations cannot retain the attempted grant',async()=>{
  const f=fixture();let reads=0;
  f.services.verificationHold=async()=>{if(++reads>1)f.member.joinedTimestamp++;return false;};
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/Membership changed/);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.marked,0);
});
test('gate role validation rejects managed, shared, everyone, and uneditable roles',()=>{
  const f=fixture(),u=f.roles.get('u'),v=f.roles.get('v');
  for(const [a,b] of [[{...u,managed:true},v],[u,u],[{...u,id:'guild'},v],[u,{...v,editable:false}]])
    assert.throws(()=>validateGateRoles(f.guild,a,b),/Gate roles/);
});
test('a compromised manager cannot disable the gate or edit its settings',async()=>{
  for(const command of ['disable','settings','protect','panel','init']) {
    let reply;
    const guild={id:'123456789012345678',ownerId:'223456789012345678',fetch:async()=>guild};
    const interaction={isChatInputCommand:()=>true,commandName:'security',guild,
      guildId:guild.id,user:{id:'323456789012345678'},memberPermissions:{has:()=>true},
      deferReply:async()=>{},editReply:async value=>{reply=value;},options:{getSubcommand:()=>command}};
    await handleSecurityCommand(interaction);
    assert.match(typeof reply==='string'?reply:reply.content,/Only the current server owner/);
  }
});

test('an owner-selected ordinary access role is granted without granting moderation permissions',async()=>{
  const f=fixture();
  f.roles.get('v').permissions.bitfield=P.ViewChannel|P.SendMessages|P.Connect|P.ReadMessageHistory;
  await grantVerifiedRoles(f.guild,'member',{},'sid',f.services);
  assert.deepEqual(f.changes,[['add','v'],['remove','u']]);assert.equal(f.marked,1);
});

test('persistent quarantine blocks verification even if the member no longer has its role',async()=>{
  for(const status of ['applying','active','review']) {
    const f=fixture();f.quarantineStatus=status;
    await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/quarantined/);
    assert.equal(f.fetches,0);assert.deepEqual(f.changes,[]);assert.equal(f.marked,0);
  }
});

test('a live Quarantined role blocks grants even without a persisted quarantine case',async()=>{
  const f=fixture();f.row.quarantine_role_id='q';
  f.member.roles.cache.set('q',{id:'q'});
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/Quarantined role/);
  assert.deepEqual(f.changes,[]);assert.equal(f.marked,0);
});

test('quarantine activated during role calls rolls back the attempted Verified grant',async()=>{
  const f=fixture(),add=f.member.roles.add;
  f.member.roles.add=async role=>{await add(role);if((role.id||role)==='v')f.quarantineStatus='active';};
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/quarantined/);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.member.roles.cache.has('u'),true);assert.equal(f.marked,0);
});

test('an external Quarantined role assignment during granting is caught by the postcheck',async()=>{
  const f=fixture(),add=f.member.roles.add;f.row.quarantine_role_id='q';
  f.member.roles.add=async role=>{await add(role);if((role.id||role)==='v')f.member.roles.cache.set('q',{id:'q'});};
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/quarantined during/);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.member.roles.cache.has('q'),true);assert.equal(f.marked,0);
});

test('a changed verification-role configuration cannot complete a stale role grant',async()=>{
  const f=fixture(),add=f.member.roles.add;
  f.member.roles.add=async role=>{await add(role);if((role.id||role)==='v')f.row.verified_role_id='replacement';};
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/configuration changed/);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.marked,0);
});

test('quarantined members cannot start or reissue a verification challenge',async()=>{
  for(const persisted of [true,false]) {
    const f=fixture();f.row.quarantine_role_id='q';
    if(!persisted) f.member.roles.cache.set('q',{id:'q'});
    const replies=[];let issued=0;
    const interaction={guild:f.guild,guildId:f.guild.id,user:{id:'member'},deferReply:async()=>{},editReply:async value=>replies.push(value)};
    await startChallenge(interaction,{withGuildLock:async(id,callback)=>callback({execute:async()=>[[f.row]]}),
      verificationHold:async()=>false,isQuarantined:async()=>persisted,beginWebChallenge:async()=>{issued++;}});
    assert.equal(issued,0);assert.match(replies[0],/quarantin/i);assert.deepEqual(f.changes,[]);
  }
});

test('a permission-free Verified role with a moderation channel allow cannot be assigned',async()=>{
  const f=fixture();
  f.guild.channels.fetch=async()=>new Map([['channel',{id:'channel',guildId:f.guild.id,
    permissionOverwrites:{cache:new Map([['v',{type:0,allow:{bitfield:P.ManageMessages}}]])}}]]);
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/privileged or unsupported channel/);
  assert.deepEqual(f.changes,[]);assert.equal(f.marked,0);
});

test('a newly privileged channel overwrite after role assignment compensates the Verified grant',async()=>{
  const f=fixture();let reads=0;
  f.guild.channels.fetch=async()=>++reads===1?new Map():new Map([['channel',{id:'channel',guildId:f.guild.id,
    permissionOverwrites:{cache:new Map([['v',{type:0,allow:{bitfield:P.ManageMessages}}]])}}]]);
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/privileged or unsupported channel/);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.member.roles.cache.has('u'),true);assert.equal(f.marked,0);
});

const unsafeUnverifiedChannels=f=>new Map([['channel',{id:'channel',guildId:f.guild.id,
  permissionOverwrites:{cache:new Map([['u',{type:0,allow:{bitfield:P.ManageMessages}}]])}}]]);

test('rollback never re-adds an unsafe Unverified role and removes an existing unsafe carrier',async()=>{
  for(const unsafe of ['channel','guild']) {
    const f=fixture(),remove=f.member.roles.remove;let changed=false;
    f.guild.channels.fetch=async()=>changed&&unsafe==='channel'?unsafeUnverifiedChannels(f):new Map();
    f.member.roles.remove=async role=>{
      await remove(role);
      if((role.id||role)==='u'&&!changed) {
        changed=true;
        if(unsafe==='guild') f.roles.get('u').permissions.bitfield=P.ManageMessages;
        // Simulate an external administrator re-adding the now-unsafe role.
        f.member.roles.cache.set('u',f.roles.get('u'));
      }
    };
    await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/Gate roles|privileged or unsupported/);
    assert.deepEqual(f.changes,[['add','v'],['remove','u'],['remove','u'],['remove','v']]);
    assert.equal(f.member.roles.cache.has('u'),false);assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.marked,0);
  }
});

test('failed Unverified compensation cannot prevent removing the attempted Verified grant',async t=>{
  t.mock.method(console,'log',()=>{});
  const f=fixture(),add=f.member.roles.add;
  f.member.roles.add=async role=>{
    if((role.id||role)==='u') throw new Error('Unverified restoration failed');
    await add(role);
  };
  f.services.markVerified=async()=>{throw new Error('database unavailable');};
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/database unavailable/);
  assert.deepEqual(f.changes,[['add','v'],['remove','u'],['remove','v']]);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.marked,0);
});

test('failed unsafe-role removal still attempts Verified revocation independently',async t=>{
  t.mock.method(console,'log',()=>{});
  const f=fixture(),remove=f.member.roles.remove;let changed=false;
  f.guild.channels.fetch=async()=>changed?unsafeUnverifiedChannels(f):new Map();
  f.member.roles.remove=async role=>{
    const id=role.id||role;
    if(id==='u'&&changed) throw new Error('Unsafe Unverified removal failed');
    await remove(role);
    if(id==='u') {changed=true;f.member.roles.cache.set('u',f.roles.get('u'));}
  };
  await assert.rejects(grantVerifiedRoles(f.guild,'member',{},'sid',f.services),/privileged or unsupported/);
  assert.equal(f.member.roles.cache.has('v'),false);assert.equal(f.marked,0);
  assert.deepEqual(f.changes,[['add','v'],['remove','u'],['remove','v']]);
});

function challengeFixture() {
  const f=fixture();let issued=0;
  f.member.roles.cache.delete('u');
  const interaction={guild:f.guild,guildId:f.guild.id,user:{id:'member',createdTimestamp:f.member.user.createdTimestamp},
    deferReply:async()=>{},editReply:async()=>{}};
  const services={withGuildLock:async(id,callback)=>callback({execute:async()=>[[f.row]]}),
    verificationHold:async()=>false,isQuarantined:async()=>false,
    beginWebChallenge:async()=>{issued++;return {kind:'cooldown'};}};
  return {...f,interaction,challengeServices:services,get issued(){return issued;}};
}

test('starting verification rechecks added Unverified roles and strips unsafe guild or channel permission drift',async()=>{
  for(const unsafe of ['channel','guild']) {
    const f=challengeFixture(),add=f.member.roles.add;let changed=false;
    f.guild.channels.fetch=async()=>changed&&unsafe==='channel'?unsafeUnverifiedChannels(f):new Map();
    f.member.roles.add=async role=>{
      await add(role);changed=true;
      if(unsafe==='guild') f.roles.get('u').permissions.bitfield=P.ManageMessages;
    };
    await assert.rejects(startChallenge(f.interaction,f.challengeServices),/Gate roles|privileged or unsupported/);
    assert.equal(f.issued,0);assert.equal(f.member.roles.cache.has('u'),false);
    assert.deepEqual(f.changes,[['add','u'],['remove','u']]);
  }
});

test('starting verification preserves benign Unverified when only the Verified overwrite becomes unsafe',async()=>{
  const f=challengeFixture(),add=f.member.roles.add;let changed=false;
  f.member.roles.add=async role=>{await add(role);changed=true;};
  f.guild.channels.fetch=async()=>!changed?new Map():new Map([['channel',{id:'channel',guildId:f.guild.id,
    permissionOverwrites:{cache:new Map([['v',{type:0,allow:{bitfield:P.ManageMessages}}]])}}]]);
  await assert.rejects(startChallenge(f.interaction,f.challengeServices),/privileged or unsupported/);
  assert.equal(f.issued,0);assert.equal(f.member.roles.cache.has('u'),true);
  assert.deepEqual(f.changes,[['add','u']]);
});

test('starting verification binds the originally read membership before any gate API call',async()=>{
  const f=challengeFixture(),add=f.member.roles.add;
  f.member.roles.add=async role=>{await add(role);f.member.joinedTimestamp++;};
  await assert.rejects(startChallenge(f.interaction,f.challengeServices),/Membership changed/);
  assert.equal(f.issued,0);assert.equal(f.member.roles.cache.has('u'),true);
});
