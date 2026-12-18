import test from 'node:test';
import assert from 'node:assert/strict';
import { buildConfig } from '../src/config.js';
import { log, sanitizeText } from '../src/logger.js';

const base={NODE_ENV:'development',PUBLIC_BASE_URL:'http://localhost:3000',DISCORD_TOKEN:'dummy-bot-credential',
  DISCORD_APPLICATION_ID:'123456789012345678',DISCORD_OAUTH_CLIENT_SECRET:'dummy-oauth-credential',
  TURNSTILE_SITE_KEY:'1x00000000000000000000AA',TURNSTILE_SECRET_KEY:'1x0000000000000000000000000000000AA',
  MYSQL_HOST:'127.0.0.1',MYSQL_USER:'sentinel',MYSQL_PASSWORD:'dummy-db-password',MYSQL_DATABASE:'sentinel'};
const production={...base,NODE_ENV:'production',PUBLIC_BASE_URL:'https://verify.example.com',
  TURNSTILE_SITE_KEY:'real-widget-site-key',TURNSTILE_SECRET_KEY:'real-widget-secret'};

test('localhost defaults bind loopback and preserve MYSQL names and testing flow',()=>{
  const config=buildConfig(base);
  assert.equal(config.webHost,'127.0.0.1');assert.equal(config.publicBaseUrl,'http://localhost:3000');
  assert.equal(config.testTurnstile,true);assert.equal(config.tokenLeakGuard,false);
  assert.equal(config.mysqlHost,'127.0.0.1');assert.equal(config.mysqlPort,3306);
  assert.equal(Object.isFrozen(config),true);
});
test('production binds loopback by default, with an explicit proxy/container bind available',()=>{
  assert.equal(buildConfig(production).webHost,'127.0.0.1');
  assert.equal(buildConfig({...production,WEB_HOST:'0.0.0.0'}).webHost,'0.0.0.0');
  assert.equal(buildConfig({...production,WEB_HOST:'::'}).webHost,'::');
});
test('HTTP and always-pass keys cannot be exposed with a wildcard or nonloopback bind',()=>{
  for(const WEB_HOST of ['0.0.0.0','::','192.168.1.10']) {
    assert.throws(()=>buildConfig({...base,WEB_HOST}),/loopback/);
    assert.throws(()=>buildConfig({...base,PUBLIC_BASE_URL:'https://localhost',WEB_HOST}),/loopback/);
  }
  assert.throws(()=>buildConfig({...base,PUBLIC_BASE_URL:'http://192.168.1.10:3000'}),/localhost/);
});
test('IPv6 localhost is supported without broadening the listener',()=>{
  const config=buildConfig({...base,PUBLIC_BASE_URL:'http://[::1]:3000',WEB_HOST:'::1'});
  assert.equal(config.webHost,'::1');assert.equal(config.publicBaseUrl,'http://[::1]:3000');
});
test('credentialed or non-origin public URLs and invalid bind values are rejected',()=>{
  for(const url of ['https://user:secret@verify.example.com','https://verify.example.com/path','https://verify.example.com?code=secret','file:///tmp'])
    assert.throws(()=>buildConfig({...production,PUBLIC_BASE_URL:url}));
  for(const WEB_HOST of ['verify.example.com','http://127.0.0.1','127.0.0.1;echo hello'])
    assert.throws(()=>buildConfig({...base,WEB_HOST}),/WEB_HOST/);
});
test('token scanning and SQL TLS flags reject misspellings instead of silently disabling',()=>{
  assert.equal(buildConfig({...base,TOKEN_LEAK_GUARD:'true',MYSQL_SSL:'true'}).tokenLeakGuard,true);
  for(const field of ['TOKEN_LEAK_GUARD','MYSQL_SSL']) assert.throws(()=>buildConfig({...base,[field]:'treu'}),/true or false/);
});
test('production cannot use HTTP or Cloudflare testing keys',()=>{
  assert.throws(()=>buildConfig({...base,NODE_ENV:'production'}),/HTTPS/);
  assert.throws(()=>buildConfig({...base,NODE_ENV:'production',PUBLIC_BASE_URL:'https://verify.example.com'}),/test keys/);
});
test('logger removes nested credentials and OAuth query values without invoking getters',()=>{
  const original=process.env.DISCORD_TOKEN;
  process.env.DISCORD_TOKEN='private-bot-credential';
  const lines=[],previous=console.log;
  let getterCalled=false;
  const fields={url:'https://verify.example.com/auth?ticket=opaque-ticket&state=opaque-state&code=opaque-code',
    error:new Error('failure private-bot-credential'),nested:{state:'another-state'}};
  fields.self=fields;
  Object.defineProperty(fields,'sensitive',{enumerable:true,get(){getterCalled=true;throw new Error('must not invoke');}});
  console.log=line=>lines.push(line);
  try {log('error','hygiene',fields);}
  finally {console.log=previous;if(original===undefined)delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=original;}
  assert.equal(getterCalled,false);assert.equal(lines.length,1);
  for(const secret of ['private-bot-credential','opaque-ticket','opaque-state','opaque-code','another-state']) assert.equal(lines[0].includes(secret),false);
  assert.equal(JSON.parse(lines[0]).self,'[Circular]');
});
test('text sanitizer preserves ordinary text and removes one-time URL credentials',()=>{
  assert.equal(sanitizeText('ordinary message'),'ordinary message');
  assert.equal(sanitizeText('/auth?code=temporary&state=nonce#fragment'),'/auth?code=[REDACTED]&state=[REDACTED]#fragment');
});
