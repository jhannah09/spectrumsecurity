import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyApplicationIdentity } from '../src/identity.js';
import { log } from '../src/logger.js';

test('startup verifies token and application pairing without echoing the token',async()=>{
  const config={token:'test-private-credential',applicationId:'123456789012345678'};
  const fake=async (url,options)=>{
    assert.equal(url,'https://discord.com/api/v10/oauth2/applications/@me');
    assert.equal(options.headers.Authorization,'Bot test-private-credential');
    return {ok:true,json:async()=>({id:config.applicationId})};
  };
  assert.equal(await verifyApplicationIdentity(config,fake),config.applicationId);
  await assert.rejects(verifyApplicationIdentity({...config,applicationId:'other'},fake),/does not belong/);
  await assert.rejects(verifyApplicationIdentity(config,async()=>({ok:false,status:401})),/HTTP 401/);
});
test('logger redacts configured secret values inside nested errors',()=>{
  const saved=process.env.DISCORD_TOKEN,output=[];
  process.env.DISCORD_TOKEN='test-private-credential';
  const original=console.log; console.log=text=>output.push(text);
  try {log('error','test',{details:{error:new Error('Failed test-private-credential'),password:'hidden'}});}
  finally {console.log=original;if(saved===undefined) delete process.env.DISCORD_TOKEN;else process.env.DISCORD_TOKEN=saved;}
  assert.equal(output.length,1); assert.ok(!output[0].includes('test-private-credential'));assert.ok(!output[0].includes('hidden'));
  assert.equal(JSON.parse(output[0]).event,'test');
});
