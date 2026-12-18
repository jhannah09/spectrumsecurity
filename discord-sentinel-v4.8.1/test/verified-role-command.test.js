import test from 'node:test';
import assert from 'node:assert/strict';
import mysql from 'mysql2/promise';
import {PermissionFlagsBits as P,ApplicationCommandOptionType as Option} from 'discord.js';
import {chooseVerifiedRole,commandDefinitions} from '../src/discord/commands.js';
import {guildConfig,closePool} from '../src/db.js';

function fixture() {
  const calls=[],audits=[];
  const state={confirmed:true,ownerId:'owner',selectedId:'verified',pending:null,failUpdate:false,failAudit:false};
  const config={guild_id:'123456789012345678',unverified_role_id:'unverified',verified_role_id:'old-verified',
    quarantine_role_id:null,enabled:1,min_account_age_days:3};
  const highest={id:'bot-highest',position:10};
  const guild={id:config.guild_id,get ownerId(){return state.ownerId;},
    fetch:async()=>{calls.push('owner-fetch');return guild;},
    members:{fetchMe:async options=>{assert.deepEqual(options,{force:true});calls.push('me-fetch');return {roles:{highest}};},
      fetch:async()=>{throw new Error('Verification role configuration must not migrate member roles');}},
    channels:{fetch:async()=>{calls.push('channels-fetch');return new Map();}}};
  const role=(id,permissions=0n,extra={})=>({id,guild,managed:false,editable:true,permissions:{bitfield:permissions},position:1,
    comparePositionTo(other){return this.position-other.position;},...extra});
  const roles=new Map([['unverified',role('unverified')],['verified',role('verified',P.ViewChannel|P.SendMessages)]]);
  guild.roles={fetch:async()=>{calls.push('roles-fetch');return roles;},
    edit:async()=>{throw new Error('Existing role definitions must not change');},
    create:async()=>{throw new Error('Role configuration must use the selected existing role');}};
  const db={
    beginTransaction:async()=>{calls.push('begin');state.pending={verifiedId:config.verified_role_id,audits:[]};},
    commit:async()=>{
      calls.push('commit');assert.ok(state.pending);config.verified_role_id=state.pending.verifiedId;
      audits.push(...state.pending.audits);state.pending=null;
    },
    rollback:async()=>{calls.push('rollback');state.pending=null;},
    execute:async(sql,args)=>{
      if(sql.startsWith('SELECT * FROM guild_security')) {
        assert.deepEqual(args,[guild.id]);calls.push('select');return [[{...config}]];
      }
      if(sql.startsWith('UPDATE guild_security SET verified_role_id=')) {
        assert.ok(state.pending);assert.deepEqual(args,[state.selectedId,guild.id]);calls.push('update');
        if(state.failUpdate) throw new Error('Role setting update failed');
        state.pending.verifiedId=args[0];return [{affectedRows:1}];
      }
      assert.match(sql,/^INSERT INTO security_events/);assert.ok(state.pending);calls.push('audit');
      if(state.failAudit) throw new Error('Audit persistence failed');
      state.pending.audits.push({guildId:args[0],actorId:args[1],type:args[2],details:JSON.parse(args[3])});
      return [{affectedRows:1}];
    },
  };
  const interaction={guild,guildId:guild.id,user:{id:'owner'},options:{
    getBoolean:name=>{assert.equal(name,'confirm');return state.confirmed;},
    getRole:name=>{assert.equal(name,'role');return {id:state.selectedId};},
  }};
  return {calls,audits,state,config,guild,roles,role,db,interaction};
}

test('unconfirmed verified-role changes perform no API reads, database work or member migration',async()=>{
  const f=fixture();f.state.confirmed=false;
  assert.equal(await chooseVerifiedRole(f.interaction,f.db),'No changes made.');
  assert.deepEqual(f.calls,[]);assert.equal(f.config.verified_role_id,'old-verified');assert.deepEqual(f.audits,[]);
});

test('a fresh owner transfer blocks role configuration before any database operation',async()=>{
  const f=fixture();f.state.ownerId='new-owner';
  assert.match(await chooseVerifiedRole(f.interaction,f.db),/Only the current server owner/);
  assert.deepEqual(f.calls,['owner-fetch']);assert.equal(f.config.verified_role_id,'old-verified');
});

test('an ordinary selected role is persisted and audited atomically without altering members or role definitions',async()=>{
  const f=fixture(),before={...f.config};
  const output=await chooseVerifiedRole(f.interaction,f.db);
  assert.match(output,/Future successful verifications/);assert.match(output,/no mass role migration/);
  assert.equal(f.config.verified_role_id,'verified');
  assert.deepEqual(f.config,{...before,verified_role_id:'verified'});
  assert.deepEqual(f.calls,['owner-fetch','select','roles-fetch','me-fetch','channels-fetch','begin','update','audit','commit']);
  assert.deepEqual(f.audits,[{guildId:f.guild.id,actorId:'owner',type:'verification_role_changed',
    details:{oldRoleId:'old-verified',newRoleId:'verified'}}]);
});

test('managed, default, higher and colliding gate/quarantine roles cannot become Verified',async()=>{
  for(const mutate of [
    f=>{f.roles.get('verified').managed=true;},
    f=>{f.roles.get('verified').editable=false;},
    f=>{f.roles.delete('verified');},
    f=>{f.state.selectedId=f.guild.id;f.roles.set(f.guild.id,f.role(f.guild.id));},
    f=>{f.roles.get('verified').position=10;},
    f=>{f.roles.get('verified').position=11;},
    f=>{f.state.selectedId='unverified';},
    f=>{f.state.selectedId='quarantined';f.config.quarantine_role_id='quarantined';f.roles.set('quarantined',f.role('quarantined'));},
  ]) {
    const f=fixture();mutate(f);
    let output,error;
    try {output=await chooseVerifiedRole(f.interaction,f.db);}
    catch(caught) {error=caught;}
    if(error) assert.match(error.message,/Verified role|safe ordinary-access/);
    else assert.match(output,/Choose a distinct/);
    assert.ok(!f.calls.includes('begin'));assert.equal(f.config.verified_role_id,'old-verified');assert.deepEqual(f.audits,[]);
  }
});

test('administrator, moderation and future unknown guild permissions are rejected before writing settings',async()=>{
  for(const permission of [P.Administrator,P.ManageMessages,P.ManageRoles,1n<<100n]) {
    const f=fixture();f.roles.get('verified').permissions.bitfield=permission;
    await assert.rejects(chooseVerifiedRole(f.interaction,f.db),/Verified role|safe ordinary-access/);
    assert.ok(!f.calls.includes('begin'));assert.equal(f.config.verified_role_id,'old-verified');
  }
});

test('dangerous channel allows on an empty Verified role or existing Unverified role block configuration',async()=>{
  for(const roleId of ['verified','unverified']) {
    const f=fixture();f.roles.get('verified').permissions.bitfield=0n;
    f.guild.channels.fetch=async()=>new Map([['channel',{guildId:f.guild.id,
      permissionOverwrites:{cache:new Map([[roleId,{type:0,allow:{bitfield:P.ManageMessages}}]])}}]]);
    await assert.rejects(chooseVerifiedRole(f.interaction,f.db),/privileged or unsupported channel/);
    assert.ok(!f.calls.includes('begin'));assert.equal(f.config.verified_role_id,'old-verified');
  }
});

test('ordinary channel access allows and moderation denies do not prevent choosing the role',async()=>{
  const f=fixture();
  f.guild.channels.fetch=async()=>new Map([['channel',{guildId:f.guild.id,
    permissionOverwrites:{cache:new Map([['verified',{type:0,allow:{bitfield:P.ViewChannel|P.SendMessages},deny:{bitfield:P.ManageMessages}}]])}}]]);
  await chooseVerifiedRole(f.interaction,f.db);
  assert.equal(f.config.verified_role_id,'verified');assert.equal(f.audits.length,1);
});

test('a failed setting update or audit write rolls the transaction back without a committed partial change',async()=>{
  for(const failure of ['failUpdate','failAudit']) {
    const f=fixture();f.state[failure]=true;
    await assert.rejects(chooseVerifiedRole(f.interaction,f.db),/failed/);
    assert.equal(f.config.verified_role_id,'old-verified');assert.deepEqual(f.audits,[]);
    assert.equal(f.state.pending,null);assert.equal(f.calls.at(-1),'rollback');assert.ok(!f.calls.includes('commit'));
    if(failure==='failUpdate') assert.ok(!f.calls.includes('audit'));
  }
});

test('registration exposes an existing-role selector and explicit confirmation rather than a Phase 5 interface',()=>{
  const security=commandDefinitions.find(command=>command.name==='security').toJSON();
  const command=security.options.find(option=>option.name==='verified-role');
  assert.ok(command);assert.equal(command.type,Option.Subcommand);
  assert.equal(command.options.find(option=>option.name==='role').type,Option.Role);
  assert.equal(command.options.find(option=>option.name==='role').required,true);
  assert.equal(command.options.find(option=>option.name==='confirm').type,Option.Boolean);
  assert.equal(command.options.find(option=>option.name==='confirm').required,true);
  assert.ok(!commandDefinitions.some(command=>/dashboard|platform/i.test(command.name)));
});

test('successful role selection invalidates the cached guild setting after commit',async t=>{
  const f=fixture();let reads=0,closed=0;
  const environment={NODE_ENV:'development',PUBLIC_BASE_URL:'http://localhost:3000',WEB_HOST:'127.0.0.1',WEB_PORT:'3000',
    DISCORD_TOKEN:'test-only-private-token',DISCORD_APPLICATION_ID:f.guild.id,DISCORD_OAUTH_CLIENT_SECRET:'test-only-oauth-secret',
    TURNSTILE_SITE_KEY:'1x00000000000000000000AA',TURNSTILE_SECRET_KEY:'1x0000000000000000000000000000000AA',
    MYSQL_HOST:'127.0.0.1',MYSQL_PORT:'33317',MYSQL_USER:'unused-test-user',MYSQL_PASSWORD:'unused-test-password',MYSQL_DATABASE:'unused_test_database',
    MYSQL_SSL:'false',TOKEN_LEAK_GUARD:'false',RECOVERY_ENABLED:'false'};
  const old=Object.fromEntries(Object.keys(environment).map(key=>[key,process.env[key]]));Object.assign(process.env,environment);
  t.mock.method(mysql,'createPool',()=>({execute:async(sql,args)=>{
    assert.equal(sql,'SELECT * FROM guild_security WHERE guild_id=?');assert.deepEqual(args,[f.guild.id]);reads++;
    return [[{...f.config}]];
  },end:async()=>{closed++;}}));
  try {
    assert.equal((await guildConfig(f.guild.id)).verified_role_id,'old-verified');assert.equal(reads,1);
    const commit=f.db.commit;
    f.db.commit=async()=>{
      // The old value remains cached while the transaction has not committed.
      assert.equal((await guildConfig(f.guild.id)).verified_role_id,'old-verified');assert.equal(reads,1);
      await commit();
    };
    await chooseVerifiedRole(f.interaction,f.db);
    assert.equal((await guildConfig(f.guild.id)).verified_role_id,'verified');assert.equal(reads,2);
  } finally {
    await closePool();
    for(const [key,value] of Object.entries(old)) {if(value===undefined)delete process.env[key];else process.env[key]=value;}
  }
  assert.equal(closed,1);
});
