import test from 'node:test';
import assert from 'node:assert/strict';
import {validateSiteverifyResponse, verifyTurnstile,turnstileCdata} from '../src/web/turnstile.js';
import {hashToken,isToken,randomToken} from '../src/core/tokens.js';

const config={publicHostname:'verify.example.com',turnstileSecret:'fake-secret',testTurnstile:false};
const claim={sessionId:'12345678-1234-4234-8234-123456789abc',nonce:'c032f069-2673-4c2a-83ed-c04640060928'};
const passed={success:true,hostname:'verify.example.com',action:'discord_verify',
  cdata:turnstileCdata(claim.sessionId),challenge_ts:new Date().toISOString()};

test('Turnstile expected token succeeds with bound host/action/session',()=>{
  assert.deepEqual(validateSiteverifyResponse(passed,claim,config),{valid:true});
});
test('Turnstile challenge must match exactly all three bindings',()=>{
  for(const variant of [
    {...passed,hostname:'attacker.tld'},
    {...passed,action:'other_action'},
    {...passed,cdata:'something_else'},
    {...passed,challenge_ts:new Date(Date.now()-301_000).toISOString()},
    {...passed,success:false}
  ]) assert.equal(validateSiteverifyResponse(variant,claim,config).valid,false);
});
test('Siteverify sends secret, token and idempotency key to Cloudflare',async()=>{
  const fakeFetch=async(url,options)=>{
    assert.equal(url,'https://challenges.cloudflare.com/turnstile/v0/siteverify');
    assert.equal(options.method,'POST');
    assert.equal(options.body.get('secret'),'fake-secret');
    assert.equal(options.body.get('response'),'cf_token');
    assert.equal(options.body.get('idempotency_key'),claim.nonce);
    return {ok:true,json:async()=>passed};
  };
  assert.equal((await verifyTurnstile('cf_token',claim,fakeFetch,config)).valid,true);
});
test('Cloudflare validation rejects oversize and empty tokens',async()=>{
  let called=false;
  const stub=async()=>{called=true;return {};};
  assert.equal((await verifyTurnstile('',claim,stub,config)).valid,false);
  assert.equal((await verifyTurnstile('a'.repeat(2049),claim,stub,config)).valid,false);
  assert.equal(called,false);
});
test('OAuth tickets are 256 bit random base64url and hash deterministically',()=>{
  const first=randomToken(),second=randomToken();
  assert.ok(isToken(first));assert.ok(isToken(second));assert.notEqual(first,second);
  assert.equal(hashToken(first).length,64);assert.equal(hashToken(first),hashToken(first));
  assert.equal(isToken('bad-token'),false);
});
test('Cloudflare test credentials require explicit test configuration',()=>{
  const fake={...config,testTurnstile:true};
  assert.equal(validateSiteverifyResponse({success:true,hostname:'example.com'},claim,fake).valid,true);
  assert.equal(validateSiteverifyResponse({success:true,hostname:'example.com'},claim,config).valid,false);
});
