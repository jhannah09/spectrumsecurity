import test from 'node:test';
import assert from 'node:assert/strict';
import {Client,Guild,PermissionFlagsBits as P,Routes} from 'discord.js';
import {banAttackingBot} from '../src/discord/bot-ban.js';

const gid='123456789012345678',bot='223456789012345678',owner='323456789012345678',target='423456789012345678';
const botRole='523456789012345678',actorRole='623456789012345678';
const incidentId='11111111-1111-4111-8111-111111111111',now=1_800_000_000_000;

/** Exercise the installed SDK's real Guild/Member/Role/Ban managers. Only the
 * REST transport and database are replaced; production ban arguments and SDK
 * permission/hierarchy getters are not mocked. No Discord connection is made. */
function fixture(t) {
  const client=new Client({intents:[]});
  t.after(()=>client.destroy());
  client.user=client.users._add({id:bot,username:'Spectrum Security',discriminator:'0',bot:true});
  const role=(id,name,permissions,position)=>({id,name,permissions:String(permissions),position,
    color:0,hoist:false,managed:false,mentionable:false});
  const roles=[role(gid,'@everyone',0n,0),role(botRole,'Spectrum Security',P.BanMembers|P.ViewAuditLog|P.ManageRoles,20),
    role(actorRole,'Test actor',P.Administrator,10)];
  const guild=new Guild(client,{id:gid,name:'SDK-only fixture',owner_id:owner,roles,features:[],emojis:[],stickers:[]});
  client.guilds.cache.set(gid,guild);
  const memberData=id=>({user:{id,username:id===bot?'Spectrum Security':'Test actor',discriminator:'0',bot:true},
    roles:[id===bot?botRole:actorRole],joined_at:'2026-01-01T00:00:00.000Z',deaf:false,mute:false,flags:0});
  const calls=[],state={action:null,putError:null};
  client.rest.get=async(path,options)=>{
    calls.push({method:'GET',path,options});
    if(path===Routes.guild(gid))return {id:gid,name:guild.name,owner_id:owner};
    if(path===Routes.guildRoles(gid))return roles;
    if(path===Routes.guildMember(gid,bot))return memberData(bot);
    if(path===Routes.guildMember(gid,target))return memberData(target);
    if(path===Routes.guildBan(gid,target))return {reason:null,user:memberData(target).user};
    throw new Error(`Unexpected SDK GET route: ${path}`);
  };
  client.rest.put=async(path,options)=>{
    calls.push({method:'PUT',path,options});
    assert.equal(state.action?.status,'running','durable running intent must precede the SDK request');
    if(state.putError)throw state.putError;
  };
  const persisted={id:incidentId,guild_id:gid,actor_id:target,rule_id:'nuke.actor-burst',mode:'enforce',status:'open'};
  const db={beginTransaction:async()=>calls.push({journal:'begin'}),commit:async()=>calls.push({journal:'commit'}),
    rollback:async()=>calls.push({journal:'rollback'}),execute:async(sql,args)=>{
      if(sql.startsWith('SELECT * FROM defense_bot_actions'))return [[state.action&&structuredClone(state.action)].filter(Boolean)];
      if(sql.startsWith('SELECT * FROM defense_incidents'))return [[{...persisted}]];
      if(sql.includes('INSERT INTO defense_bot_actions')) {
        state.action={id:args[0],incident_id:args[1],guild_id:args[2],actor_id:args[3],status:'planned',created_ms:args[4],updated_ms:args[5]};
        return [{affectedRows:1}];
      }
      if(sql.startsWith('INSERT INTO security_events')){calls.push({journal:args[2],details:JSON.parse(args[3])});return [{affectedRows:1}];}
      if(sql.startsWith('UPDATE defense_bot_actions SET status=?')) {
        assert.equal(args[3],gid);assert.equal(args[4],state.action.id);
        if(state.action.status!==args[5])return [{affectedRows:0}];
        state.action.status=args[0];state.action.updated_ms=args[2];return [{affectedRows:1}];
      }
      if(sql.startsWith("UPDATE defense_bot_actions SET status='review'")) {
        if(state.action&&['planned','running'].includes(state.action.status)) {
          state.action.status='review';state.action.last_error=args[0];return [{affectedRows:1}];
        }
        return [{affectedRows:0}];
      }
      throw new Error(`Unexpected SQL: ${sql}`);
    }};
  const incident={id:incidentId,guildId:gid,actorId:target,kind:'nuke',ruleId:'nuke.actor-burst',mode:'enforce'};
  const run=()=>banAttackingBot(guild,incident,db,{now:()=>now,
    defenseConfig:async()=>({policy:{mode:'enforce',banAttackingBots:true,banUserAttackers:false},hold:true})});
  return {client,guild,roles,state,calls,run,puts:()=>calls.filter(call=>call.method==='PUT')};
}

test('installed SDK serializes the committed bot ban to the exact target route and preserves history',async t=>{
  const f=fixture(t),result=await f.run();
  assert.equal(result.status,'applied');assert.equal(f.state.action.status,'applied');
  assert.deepEqual(f.puts(),[{method:'PUT',path:Routes.guildBan(gid,target),options:{
    body:{delete_message_seconds:0},reason:`Spectrum Security confirmed bot ban ${f.state.action.id}`}}]);
  assert.ok(f.calls.findIndex(call=>call.journal==='commit')<f.calls.findIndex(call=>call.method==='PUT'));
  assert.ok(f.calls.some(call=>call.method==='GET'&&call.path===Routes.guildBan(gid,target)));
  assert.ok(f.calls.filter(call=>call.method==='GET').every(call=>!call.path.includes('[object Object]')));
});
test('a lower managed integration role does not exempt an attacking bot from a confirmed ban',async t=>{
  const f=fixture(t);f.roles[1].managed=true;f.roles[2].managed=true;
  const result=await f.run();assert.equal(result.status,'applied');assert.equal(f.puts().length,1);
  assert.equal(f.puts()[0].path,Routes.guildBan(gid,target));
});

test('real SDK hierarchy rejects an attacking administrator bot above Spectrum Security without a ban request',async t=>{
  const f=fixture(t);f.roles[2].position=30;
  const result=await f.run();assert.equal(result.status,'blocked');assert.match(result.message,/hierarchy/);
  assert.equal(f.puts().length,0);assert.equal(f.state.action,null);
  const refusal=f.calls.find(call=>call.journal==='attacking_bot_ban_needs_review');
  assert.equal(refusal.details.incidentId,incidentId);assert.match(refusal.details.error,/hierarchy/);
});

test('real SDK permission data rejects missing Ban Members before requesting a ban',async t=>{
  const f=fixture(t);f.roles[1].permissions=String(P.ViewAuditLog|P.ManageRoles);
  f.guild.roles.cache.get(botRole)._patch(f.roles[1]);
  const result=await f.run();assert.equal(result.status,'blocked');assert.match(result.message,/Ban Members/);
  assert.equal(f.puts().length,0);assert.equal(f.state.action,null);
});

test('fresh SDK role refresh still blocks a ban if a previously cached permission was removed',async t=>{
  const f=fixture(t);f.roles[1].permissions=String(P.ViewAuditLog|P.ManageRoles);
  const result=await f.run();assert.equal(result.status,'blocked');assert.equal(f.puts().length,0);
  assert.equal(f.state.action,null);
});

test('a transport failure retains review and never blindly repeats the real SDK ban request',async t=>{
  const f=fixture(t);f.state.putError=new Error('Transport outcome unknown');
  const first=await f.run();assert.equal(first.status,'review');assert.equal(f.state.action.status,'review');
  const second=await f.run();assert.equal(second.status,'review');assert.equal(f.puts().length,1);
});
