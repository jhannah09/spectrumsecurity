import test from 'node:test';
import assert from 'node:assert/strict';
import {MessageFlags} from 'discord.js';
import {buildConfig} from '../src/config.js';
import {verificationEnabled} from '../src/feature-flags.js';
import {handleVerificationInteraction,repairGrants} from '../src/discord/verification.js';
import {gateEnforcementProblem} from '../src/discord/defense-commands.js';

const antiNukeOnly={NODE_ENV:'production',DISCORD_TOKEN:'dummy-bot-credential',DISCORD_APPLICATION_ID:'123456789012345678',
  MYSQL_HOST:'127.0.0.1',MYSQL_USER:'sentinel',MYSQL_PASSWORD:'dummy-db-password',MYSQL_DATABASE:'sentinel',VERIFICATION_ENABLED:'false'};
const full={...antiNukeOnly,VERIFICATION_ENABLED:undefined,PUBLIC_BASE_URL:'https://verify.example.com',DISCORD_OAUTH_CLIENT_SECRET:'dummy-oauth-credential',
  TURNSTILE_SITE_KEY:'real-widget-site-key',TURNSTILE_SECRET_KEY:'real-widget-secret'};

async function withFlag(value,fn) {
  const previous=process.env.VERIFICATION_ENABLED;
  if(value===undefined)delete process.env.VERIFICATION_ENABLED;else process.env.VERIFICATION_ENABLED=value;
  try {return await fn();} finally {if(previous===undefined)delete process.env.VERIFICATION_ENABLED;else process.env.VERIFICATION_ENABLED=previous;}
}

test('verification is enabled by default and only the literal strings true/false are accepted',()=>{
  assert.equal(verificationEnabled({}),true);
  assert.equal(verificationEnabled({VERIFICATION_ENABLED:''}),true);
  assert.equal(verificationEnabled({VERIFICATION_ENABLED:'true'}),true);
  assert.equal(verificationEnabled({VERIFICATION_ENABLED:'false'}),false);
  assert.equal(buildConfig(full).verificationEnabled,true,'default keeps the existing behavior');
  for(const bad of ['no','FALSE','0','off','treu'])assert.throws(()=>buildConfig({...antiNukeOnly,VERIFICATION_ENABLED:bad}),/VERIFICATION_ENABLED must be true or false/,bad);
});

test('an anti-nuke-only deployment needs no OAuth, Turnstile, public URL or web settings',()=>{
  const config=buildConfig(antiNukeOnly);
  assert.equal(config.verificationEnabled,false);
  for(const field of ['oauthClientSecret','publicBaseUrl','publicHostname','port','webHost','turnstileSiteKey','turnstileSecret'])assert.equal(config[field],null,field);
  assert.equal(config.isHttps,false);assert.equal(config.testTurnstile,false);
  assert.equal(config.token,'dummy-bot-credential');assert.equal(config.mysqlHost,'127.0.0.1');
  assert.equal(Object.isFrozen(config),true);
  // Core requirements remain: the bot token and the database are never optional.
  for(const field of ['DISCORD_TOKEN','DISCORD_APPLICATION_ID','MYSQL_HOST','MYSQL_USER','MYSQL_PASSWORD','MYSQL_DATABASE'])
    assert.throws(()=>buildConfig({...antiNukeOnly,[field]:undefined}),new RegExp(`Missing required environment variable: ${field}`),field);
  assert.throws(()=>buildConfig({...antiNukeOnly,MYSQL_PORT:'70000'}),/Invalid port/);
});

test('when verification stays enabled every web requirement is still enforced',()=>{
  for(const field of ['PUBLIC_BASE_URL','DISCORD_OAUTH_CLIENT_SECRET','TURNSTILE_SITE_KEY','TURNSTILE_SECRET_KEY'])
    assert.throws(()=>buildConfig({...full,[field]:undefined}),/Missing required environment variable|Invalid or missing PUBLIC_BASE_URL/,field);
  assert.throws(()=>buildConfig({...full,PUBLIC_BASE_URL:'http://verify.example.com'}),/HTTPS/);
  assert.equal(buildConfig({...full,VERIFICATION_ENABLED:'true'}).publicBaseUrl,'https://verify.example.com');
});

test('verification buttons and commands refuse politely instead of starting a web challenge',async()=>{
  await withFlag('false',async()=>{
    const replies=[];
    const make=extra=>({isButton:()=>false,isChatInputCommand:()=>false,reply:async value=>{replies.push(value);},...extra});
    for(const interaction of [make({isButton:()=>true,customId:'gate:start'}),make({isChatInputCommand:()=>true,commandName:'verify'})]) {
      assert.equal(await handleVerificationInteraction(interaction),true);
    }
    assert.equal(replies.length,2);
    for(const reply of replies){assert.match(reply.content,/not enabled/);assert.equal(reply.flags,MessageFlags.Ephemeral);}
    // Unrelated interactions are left alone.
    assert.equal(await handleVerificationInteraction(make({isButton:()=>true,customId:'other'})),false);
    assert.equal(await handleVerificationInteraction(make({isChatInputCommand:()=>true,commandName:'defense'})),false);
    assert.equal(replies.length,2);
  });
});

test('grant repair does nothing, and touches no database, when verification is disabled',async()=>{
  await withFlag('false',async()=>assert.equal(await repairGrants({guilds:{fetch:()=>{throw new Error('must not be called');}}}),undefined));
});

test('enforce mode only demands a verification gate when the gate exists in this deployment',async()=>{
  const db={execute:async()=>{throw new Error('database must not be read without a gate');}};
  assert.equal(await gateEnforcementProblem({guildId:'1'},db,{VERIFICATION_ENABLED:'false'}),null);
  const noGate={execute:async sql=>{assert.match(sql,/guild_security/);return [[undefined]];}};
  const message=await gateEnforcementProblem({guildId:'1'},noGate,{});
  assert.match(message,/Enable the join gate/);
  assert.match(message,/VERIFICATION_ENABLED=false/,'the refusal tells operators how to run anti-nuke only');
  const disabledGate={execute:async()=>[[{enabled:0}]]};
  assert.match(await gateEnforcementProblem({guildId:'1'},disabledGate,{VERIFICATION_ENABLED:'true'}),/Enable the join gate/);
});

// src/index.js starts the bot when imported, so these safety-critical wiring points are
// asserted against its source. They protect members from being locked out: without
// verification nobody could ever complete a challenge for a gate left enabled in the DB.
import {readFileSync} from 'node:fs';
test('startup wiring never applies a gate or starts the web server when verification is disabled',()=>{
  const source=readFileSync(new URL('../src/index.js',import.meta.url),'utf8');
  assert.match(source,/if \(!verificationEnabled\(\) \|\| !security\?\.enabled\) return;/,'join handler must skip the gate');
  assert.match(source,/if \(verificationEnabled\(\)\) webServer = await startWebServer\(client\);/,'web server must be conditional');
  assert.match(source,/!verificationEnabled\(\) && interaction\.isChatInputCommand\?\.\(\) && interaction\.commandName==='security'/,'gate setup commands must refuse');
  assert.ok(source.indexOf('!verificationEnabled() && interaction.isChatInputCommand')<source.indexOf('await handleSecurityCommand(interaction)'),'refusal must run before the security handler');
});
