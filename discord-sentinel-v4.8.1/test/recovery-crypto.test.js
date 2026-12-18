import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createCipheriv, createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { canonicalJson } from '../src/recovery/schema.js';
import { loadRecoveryKeys, sealRecovery, openRecovery } from '../src/recovery/crypto.js';

const binding = { purpose:'snapshot', guildId:'123456789012345678', id:'195e8384-6097-40d5-b38f-2e24f398c777' };
const key = Buffer.alloc(32, 7), next = Buffer.alloc(32, 19);
const json = (activeKeyId='old', keys={ old:key.toString('base64'), next:next.toString('base64') }) => JSON.stringify({ activeKeyId, keys });
const keyring = () => loadRecoveryKeys({ RECOVERY_KEYS_JSON:json() });
const payload = { version:1, nested:{ a:1, z:['private configuration', false] } };
const clone = value => JSON.parse(JSON.stringify(value));

test('recovery encrypts canonical JSON with fresh nonces and authenticates round trips',()=>{
  const first=sealRecovery(payload,binding,keyring()),second=sealRecovery(payload,binding,keyring());
  assert.equal(first.algorithm,'AES-256-GCM');assert.equal(first.version,1);
  assert.notEqual(first.nonce,second.nonce);assert.notEqual(first.ciphertext,second.ciphertext);
  assert.ok(!JSON.stringify(first).includes('private configuration'));
  assert.deepEqual(openRecovery(first,binding,keyring()),payload);
  assert.equal(first.sha256,createHash('sha256').update(canonicalJson(payload)).digest('hex'));
});
test('database tampering with metadata, ciphertext, hash, nonce or authentication tag fails closed',()=>{
  const envelope=sealRecovery(payload,binding,keyring());
  for(const mutate of [
    value=>{value.version=2;},value=>{value.algorithm='AES-128-GCM';},value=>{value.keyId='next';},
    value=>{value.sha256='0'.repeat(64);},value=>{value.nonce=Buffer.alloc(12).toString('base64');},
    value=>{value.tag=Buffer.alloc(16).toString('base64');},
    value=>{const bytes=Buffer.from(value.ciphertext,'base64');bytes[0]^=1;value.ciphertext=bytes.toString('base64');},
    value=>{value.extra='untrusted';}
  ]) {const changed=clone(envelope);mutate(changed);assert.throws(()=>openRecovery(changed,binding,keyring()),/^Error: Recovery data could not be authenticated$/);}
});
test('recovery ciphertext cannot be moved between guilds, object IDs, or purposes',()=>{
  const envelope=sealRecovery(payload,binding,keyring());
  for(const context of [{...binding,guildId:'223456789012345678'},{...binding,purpose:'plan'},
    {...binding,id:'295e8384-6097-40d5-b38f-2e24f398c777'}]) {
    assert.throws(()=>openRecovery(envelope,context,keyring()),/could not be authenticated/);
    const forged=clone(envelope);forged.context=context;
    assert.throws(()=>openRecovery(forged,context,keyring()),/could not be authenticated/);
  }
});
test('key rotation keeps earlier backups readable while new backups use the new active key',()=>{
  const earlier=sealRecovery(payload,binding,keyring());
  const rotated=loadRecoveryKeys({RECOVERY_KEYS_JSON:json('next')});
  const recent=sealRecovery(payload,binding,rotated);
  assert.equal(recent.keyId,'next');assert.deepEqual(openRecovery(earlier,binding,rotated),payload);
  const dropped=loadRecoveryKeys({RECOVERY_KEYS_JSON:json('next',{next:next.toString('base64')})});
  assert.throws(()=>openRecovery(earlier,binding,dropped),/could not be authenticated/);
});
test('recovery key loading rejects malformed, weak-length, oversized or ambiguous key configuration',()=>{
  const invalid=[{}, {RECOVERY_KEYS_JSON:'broken'}, {RECOVERY_KEYS_JSON:json('absent')},
    {RECOVERY_KEYS_JSON:json('old',{old:Buffer.alloc(31).toString('base64')})},
    {RECOVERY_KEYS_JSON:json('old',{old:key.toString('base64').replace('=','')})},
    {RECOVERY_KEYS_JSON:json(),RECOVERY_KEY_FILE:'/unused'},
    {RECOVERY_KEYS_JSON:JSON.stringify({activeKeyId:'old',keys:{old:key.toString('base64')},token:'do-not-print'})},
    {RECOVERY_KEYS_JSON:json('old',Object.fromEntries(Array.from({length:33},(_,i)=>[i?'key'+i:'old',key.toString('base64')])))},
    {RECOVERY_KEYS_JSON:' '.repeat(65537)+'{}'}];
  for(const env of invalid) assert.throws(()=>loadRecoveryKeys(env),/^Error: Recovery key configuration is invalid$/);
});
test('secret key files are bounded regular files with owner-only permissions and are not followed through symlinks',()=>{
  const directory=mkdtempSync(join(tmpdir(),'sentinel-recovery-keys-'));
  const file=join(directory,'keys.json');
  try {
    writeFileSync(file,json(),{mode:0o600});
    assert.equal(loadRecoveryKeys({RECOVERY_KEY_FILE:file}).activeKeyId,'old');
    chmodSync(file,0o400);assert.equal(loadRecoveryKeys({RECOVERY_KEY_FILE:file}).keys.size,2);
    if(process.platform!=='win32') {
      chmodSync(file,0o644);assert.throws(()=>loadRecoveryKeys({RECOVERY_KEY_FILE:file}),/configuration is invalid/);
      chmodSync(file,0o600);symlinkSync(file,join(directory,'alias'));
      assert.throws(()=>loadRecoveryKeys({RECOVERY_KEY_FILE:join(directory,'alias')}),/configuration is invalid/);
    }
    assert.throws(()=>loadRecoveryKeys({RECOVERY_KEY_FILE:directory}),/configuration is invalid/);
    chmodSync(file,0o600);
    writeFileSync(file,' '.repeat(65537));assert.throws(()=>loadRecoveryKeys({RECOVERY_KEY_FILE:file}),/configuration is invalid/);
  } finally {rmSync(directory,{recursive:true,force:true});}
});
test('oversized plaintext, malformed base64, unsupported context and getters cannot escape generic errors',()=>{
  assert.throws(()=>sealRecovery('x'.repeat(8*1024*1024),binding,keyring()),/^Error: Recovery encryption failed$/);
  assert.throws(()=>sealRecovery(payload,{...binding,purpose:'other'},keyring()),/encryption failed/);
  const envelope=sealRecovery(payload,binding,keyring());
  for(const field of ['nonce','tag','ciphertext']) {
    const changed=clone(envelope);changed[field]='not base64!';
    assert.throws(()=>openRecovery(changed,binding,keyring()),/could not be authenticated/);
  }
  let invoked=false;const secret={};Object.defineProperty(secret,'version',{get(){invoked=true;throw new Error('secret');},enumerable:true});
  assert.throws(()=>openRecovery(secret,binding,keyring()),/could not be authenticated/);assert.equal(invoked,false);
});
test('an authenticated compression bomb is rejected before unbounded plaintext expansion',()=>{
  const plain=Buffer.from('"'+'a'.repeat(8*1024*1024)+'"');
  const envelope={version:1,algorithm:'AES-256-GCM',keyId:'old',nonce:Buffer.alloc(12,2).toString('base64'),
    tag:'',ciphertext:'',sha256:createHash('sha256').update(plain).digest('hex'),context:binding};
  const cipher=createCipheriv('aes-256-gcm',key,Buffer.from(envelope.nonce,'base64'));
  cipher.setAAD(Buffer.from(canonicalJson({version:envelope.version,algorithm:envelope.algorithm,keyId:envelope.keyId,sha256:envelope.sha256,context:binding})));
  envelope.ciphertext=Buffer.concat([cipher.update(gzipSync(plain)),cipher.final()]).toString('base64');
  envelope.tag=cipher.getAuthTag().toString('base64');
  assert.throws(()=>openRecovery(envelope,binding,keyring()),/could not be authenticated/);
});
