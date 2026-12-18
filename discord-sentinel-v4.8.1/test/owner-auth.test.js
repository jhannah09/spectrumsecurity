import test from 'node:test';
import assert from 'node:assert/strict';
import {PermissionFlagsBits as P} from 'discord.js';
import {OwnerAuthorizationError,fetchGuildIdentity,requireGuildOwner,authorizeGuildAccess} from '../src/discord/owner-auth.js';

const guildId='1353311365464592456',ownerId='2353311365464592456',otherId='2353311365464592457';
function fixture({cachedOwnerId=otherId,currentOwnerId=ownerId,userId=ownerId,manager=false}={}) {
  const state={fetches:0};
  const fresh={id:guildId,ownerId:currentOwnerId};
  const guild={id:guildId,ownerId:cachedOwnerId,fetch:async()=>{state.fetches++;return fresh;}};
  const interaction={guild,guildId,user:{id:userId},memberPermissions:{has:bit=>manager&&bit===P.ManageGuild}};
  return {state,fresh,guild,interaction};
}

test('fresh lookup accepts the real owner despite an absent or stale cached owner',async()=>{
  for(const cachedOwnerId of [undefined,null,otherId]) {
    const f=fixture({cachedOwnerId});
    f.guild.ownerId=cachedOwnerId;
    assert.equal(await requireGuildOwner(f.interaction),f.fresh);
    assert.equal(f.state.fetches,1);assert.equal(f.guild.ownerId,cachedOwnerId);
    assert.equal(f.interaction.guild,f.guild);
  }
});

test('a transferred owner is refused using current Discord identity with useful nonmention diagnostics',async()=>{
  const f=fixture({cachedOwnerId:ownerId,currentOwnerId:otherId});
  await assert.rejects(requireGuildOwner(f.interaction),error=>{
    assert.ok(error instanceof OwnerAuthorizationError);assert.equal(error.code,'OWNER_REQUIRED');
    assert.equal(error.guildId,guildId);assert.equal(error.ownerId,otherId);assert.equal(error.userId,ownerId);
    assert.match(error.message,new RegExp(otherId));assert.match(error.message,new RegExp(ownerId));
    assert.doesNotMatch(error.message,/<@/);return true;
  });
  assert.equal(f.state.fetches,1);
});

test('manager and Administrator authority never substitute for actual ownership',async()=>{
  for(const permissions of [{has:()=>true},{has:bit=>bit===P.ManageGuild},{has:bit=>bit===P.Administrator}]) {
    const f=fixture({userId:otherId});f.interaction.memberPermissions=permissions;
    await assert.rejects(requireGuildOwner(f.interaction),{code:'OWNER_REQUIRED'});
    await assert.rejects(authorizeGuildAccess(f.interaction,{ownerOnly:true}),{code:'OWNER_REQUIRED'});
  }
});

test('only read-only manager access is allowed and the verified owner bypasses missing interaction permission bits',async()=>{
  const manager=fixture({userId:otherId,manager:true});
  assert.equal(await authorizeGuildAccess(manager.interaction),manager.fresh);
  await assert.rejects(authorizeGuildAccess(manager.interaction,{ownerOnly:true}),{code:'OWNER_REQUIRED'});
  for(const memberPermissions of [undefined,null,{has:()=>false}]) {
    const f=fixture();f.interaction.memberPermissions=memberPermissions;
    assert.equal(await authorizeGuildAccess(f.interaction),f.fresh);
    assert.equal(await authorizeGuildAccess(f.interaction,{ownerOnly:true}),f.fresh);
  }
  const ordinary=fixture({userId:otherId});
  await assert.rejects(authorizeGuildAccess(ordinary.interaction),error=>{
    assert.equal(error.code,'MANAGER_REQUIRED');assert.match(error.message,new RegExp(ownerId));return true;
  });
});

test('missing or mismatched interaction guilds stop before any ownership fetch',async()=>{
  for(const mutate of [
    f=>{f.interaction.guild=null;},f=>{f.guild.fetch=null;},f=>{f.interaction.guildId=otherId;},
    f=>{f.interaction.guildId=1353311365464592456;},f=>{f.guild.id='not-a-guild';},
  ]) {
    const f=fixture();mutate(f);
    await assert.rejects(fetchGuildIdentity(f.interaction),OwnerAuthorizationError);
    assert.equal(f.state.fetches,0);
  }
});

test('a fresh lookup cannot authorize a foreign or malformed server identity',async()=>{
  for(const value of [null,{id:otherId,ownerId},{id:1353311365464592456,ownerId},{id:guildId}]) {
    const f=fixture();f.guild.fetch=async()=>value;
    await assert.rejects(requireGuildOwner(f.interaction),OwnerAuthorizationError);
  }
});

test('missing, numeric or unverified raw owner_id values fail closed',async()=>{
  for(const owner of [undefined,null,'',2353311365464592456,'owner','02353311365464592456']) {
    const f=fixture();f.fresh.ownerId=owner;f.fresh.owner_id=ownerId;
    await assert.rejects(requireGuildOwner(f.interaction),{code:'OWNER_ID_UNAVAILABLE'});
  }
});

test('nearby snowflake strings remain distinct and numeric caller IDs are never coerced',async()=>{
  const f=fixture({userId:otherId});
  await assert.rejects(requireGuildOwner(f.interaction),error=>error.ownerId===ownerId&&error.userId===otherId);
  for(const userId of [2353311365464592456,null,undefined,'',{},'owner']) {
    const invalid=fixture({userId});
    // fixture defaults intentionally normalize undefined; exercise it directly.
    invalid.interaction.user={id:userId};
    await assert.rejects(requireGuildOwner(invalid.interaction),{code:'INVOKER_ID_INVALID'});
    assert.equal(invalid.state.fetches,0);
  }
});

test('Discord lookup failure cannot fall back to cached owner and does not expose its raw error',async()=>{
  const f=fixture({cachedOwnerId:ownerId}),cause=new Error('private-token-in-network-error');
  f.guild.fetch=async()=>{throw cause;};
  await assert.rejects(requireGuildOwner(f.interaction),error=>{
    assert.equal(error.code,'OWNER_LOOKUP_FAILED');assert.equal(error.cause,cause);
    assert.doesNotMatch(error.message,/private-token/);assert.equal(error.ownerId,null);return true;
  });
});

test('authorization mode must be an explicit boolean and cannot be coerced by callers',async()=>{
  const f=fixture();
  for(const ownerOnly of ['true',1,0,null])
    await assert.rejects(authorizeGuildAccess(f.interaction,{ownerOnly}),/ownerOnly must be a boolean/);
  assert.equal(f.state.fetches,0);
});
