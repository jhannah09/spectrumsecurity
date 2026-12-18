import test from 'node:test';
import assert from 'node:assert/strict';
import {chmodSync,mkdirSync,mkdtempSync,rmSync,symlinkSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {RECOVERY_KEY_PROBLEMS,loadRecoveryKeys,recoveryKeyProblem} from '../src/recovery/crypto.js';
import {buildConfig} from '../src/config.js';

const posix=process.platform!=='win32';
const KEY=Buffer.alloc(32,7).toString('base64');
const good=(extra={})=>JSON.stringify({activeKeyId:'v1',keys:{v1:KEY,...extra}});
const dir=mkdtempSync(join(tmpdir(),'sentinel-key-diagnostics-'));
test.after(()=>rmSync(dir,{recursive:true,force:true}));
const file=(name,content,mode=0o600)=>{const path=join(dir,name);writeFileSync(path,content,{mode});chmodSync(path,mode);return path;};
const problem=env=>recoveryKeyProblem(env);

test('valid configurations report no problem, from either source',()=>{
  assert.equal(problem({RECOVERY_KEYS_JSON:good()}),null);
  assert.equal(problem({RECOVERY_KEY_FILE:file('valid.json',good())}),null);
  assert.equal(problem({RECOVERY_KEYS_JSON:good(),RECOVERY_KEY_FILE:''}),null,'an empty variable counts as unset');
});

test('missing and ambiguous key sources are told apart',()=>{
  assert.equal(problem({}),RECOVERY_KEY_PROBLEMS.source_none);
  assert.equal(problem({RECOVERY_KEYS_JSON:'',RECOVERY_KEY_FILE:'   '}),RECOVERY_KEY_PROBLEMS.source_none);
  assert.equal(problem({RECOVERY_KEYS_JSON:good(),RECOVERY_KEY_FILE:'/anything'}),RECOVERY_KEY_PROBLEMS.source_both);
});

test('key file problems each get a specific, actionable explanation',()=>{
  const cases=[
    [join(dir,'does-not-exist.json'),'file_missing'],
    [join(dir,'nope','still-missing.json'),'file_missing'],
    [dir,'file_not_regular'],
    [file('empty.json',''),'file_empty'],
    [file('big.json','x'.repeat(65 * 1024)),'file_too_large'],
    [file('bad-utf8.json',Buffer.from([0x7b,0xff,0xfe,0x7d])),'file_encoding'],
    [file('not-json.json','this is not json'),'json'],
  ];
  for(const [path,code] of cases)assert.equal(problem({RECOVERY_KEY_FILE:path}),RECOVERY_KEY_PROBLEMS[code],code);
  assert.equal(problem({RECOVERY_KEY_FILE:'\0'}),RECOVERY_KEY_PROBLEMS.file_path);
  assert.equal(problem({RECOVERY_KEY_FILE:'x'.repeat(5000)}),RECOVERY_KEY_PROBLEMS.file_path);
});

test('a key file readable by other users is explained with the exact fix',{skip:!posix},()=>{
  const open=file('open-perms.json',good(),0o644);
  assert.equal(problem({RECOVERY_KEY_FILE:open}),RECOVERY_KEY_PROBLEMS.file_permissions);
  assert.match(RECOVERY_KEY_PROBLEMS.file_permissions,/chmod 600/);
  const group=file('group-perms.json',good(),0o640);
  assert.equal(problem({RECOVERY_KEY_FILE:group}),RECOVERY_KEY_PROBLEMS.file_permissions);
  chmodSync(open,0o600);
  assert.equal(problem({RECOVERY_KEY_FILE:open}),null,'chmod 600 fixes it');
  assert.equal(problem({RECOVERY_KEY_FILE:file('owner-read-only.json',good(),0o400)}),null);
});

test('a symbolic link is refused rather than followed',{skip:!posix},()=>{
  const target=file('link-target.json',good());
  const link=join(dir,'link.json');symlinkSync(target,link);
  assert.equal(problem({RECOVERY_KEY_FILE:link}),RECOVERY_KEY_PROBLEMS.file_symlink);
});

test('malformed key material is classified by what is wrong with it',()=>{
  const bad=(json,code)=>assert.equal(problem({RECOVERY_KEYS_JSON:json}),RECOVERY_KEY_PROBLEMS[code],`${code}: ${json.slice(0,60)}`);
  bad('{not json','json');
  bad('[]','structure');
  bad('null','structure');
  bad('{"keys":{}}','structure');
  bad(JSON.stringify({activeKeyId:'v1',keys:{v1:KEY},extra:1}),'structure');
  bad(JSON.stringify({activeKeyId:'v1',keys:[KEY]}),'structure');
  bad(JSON.stringify({activeKeyId:'v1',keys:{}}),'key_count');
  bad(JSON.stringify({activeKeyId:'v1',keys:Object.fromEntries(Array.from({length:33},(_,i)=>[`k${i}`,KEY]))}),'key_count');
  bad(JSON.stringify({activeKeyId:'bad id!',keys:{v1:KEY}}),'key_id');
  bad(JSON.stringify({activeKeyId:'v1',keys:{'bad key':KEY}}),'key_id');
  bad(JSON.stringify({activeKeyId:'v1',keys:{v1:Buffer.alloc(16).toString('base64')}}),'key_format');
  bad(JSON.stringify({activeKeyId:'v1',keys:{v1:'not base64 at all!'}}),'key_format');
  bad(JSON.stringify({activeKeyId:'v1',keys:{v1:KEY.replace(/=+$/,'')}}),'key_format');
  bad(JSON.stringify({activeKeyId:'v2',keys:{v1:KEY}}),'active_missing');
  bad(' '.repeat(65537)+'{}','too_large');
});

test('explanations never contain key text, JSON fragments, or file paths',()=>{
  const secrets=['SUPERSECRETKEYTEXT123','do-not-print-this-token','hunter2-fragment'];
  const secretPath=join(dir,'path-with-secret-name-xyz.json');
  const envs=[
    {RECOVERY_KEYS_JSON:`{"activeKeyId":"v1","keys":{"v1":"${secrets[0]}"}}`},
    {RECOVERY_KEYS_JSON:`{"activeKeyId":"v1","keys":{"v1":"${KEY}"},"token":"${secrets[1]}"}`},
    {RECOVERY_KEYS_JSON:`{broken ${secrets[2]} json`},
    {RECOVERY_KEYS_JSON:secrets[0]},
    {RECOVERY_KEY_FILE:secretPath},
    {RECOVERY_KEY_FILE:file('leak-check.json',`not json ${secrets[0]}`)},
  ];
  for(const env of envs) {
    const text=problem(env);
    assert.equal(typeof text,'string');
    assert.ok(Object.values(RECOVERY_KEY_PROBLEMS).includes(text),'only fixed sentences are ever returned');
    for(const secret of [...secrets,KEY,secretPath,'xyz','leak-check'])assert.ok(!text.includes(secret),`leaked ${secret}`);
  }
  // Every sentence in the table is free of dynamic content by construction.
  for(const sentence of Object.values(RECOVERY_KEY_PROBLEMS))assert.ok(!/\$\{|undefined|\[object/.test(sentence),sentence);
});

test('loadRecoveryKeys stays opaque for every one of these failures',{skip:!posix},()=>{
  const envs=[{},{RECOVERY_KEYS_JSON:good(),RECOVERY_KEY_FILE:'/x'},{RECOVERY_KEY_FILE:join(dir,'does-not-exist.json')},
    {RECOVERY_KEY_FILE:file('opaque-perms.json',good(),0o644)},{RECOVERY_KEYS_JSON:'{broken'},{RECOVERY_KEYS_JSON:JSON.stringify({activeKeyId:'z',keys:{v1:KEY}})}];
  for(const env of envs)assert.throws(()=>loadRecoveryKeys(env),/^Error: Recovery key configuration is invalid$/);
});

const base={NODE_ENV:'production',DISCORD_TOKEN:'dummy-bot-credential',DISCORD_APPLICATION_ID:'123456789012345678',
  MYSQL_HOST:'127.0.0.1',MYSQL_USER:'sentinel',MYSQL_PASSWORD:'dummy-db-password',MYSQL_DATABASE:'sentinel',VERIFICATION_ENABLED:'false'};

test('startup names the problem instead of only saying the configuration is invalid',()=>{
  const message=env=>{try {buildConfig({...base,RECOVERY_ENABLED:'true',...env});}catch(error) {return error.message;}return null;};
  const none=message({});
  assert.match(none,/^Recovery key configuration is invalid: neither RECOVERY_KEYS_JSON nor RECOVERY_KEY_FILE is set/);
  assert.match(none,/set RECOVERY_ENABLED=false to run without recovery/);
  assert.match(message({RECOVERY_KEYS_JSON:good(),RECOVERY_KEY_FILE:'/x'}),/both RECOVERY_KEYS_JSON and RECOVERY_KEY_FILE are set/);
  assert.match(message({RECOVERY_KEY_FILE:join(dir,'does-not-exist.json')}),/no file exists at the RECOVERY_KEY_FILE path/);
  assert.match(message({RECOVERY_KEYS_JSON:'{"activeKeyId":"v1","keys":{"v1":"SECRETVALUE"}}'}),/base64 text of exactly 32 bytes/);
  assert.ok(!message({RECOVERY_KEYS_JSON:'{"activeKeyId":"v1","keys":{"v1":"SECRETVALUE"}}'}).includes('SECRETVALUE'));
  if(posix)assert.match(message({RECOVERY_KEY_FILE:file('startup-perms.json',good(),0o644)}),/chmod 600/);
});

test('recovery keys are only read when recovery is enabled, and valid keys load',()=>{
  const off=buildConfig({...base,RECOVERY_ENABLED:'false',RECOVERY_KEYS_JSON:'{broken',RECOVERY_KEY_FILE:'/also/broken'});
  assert.equal(off.recoveryEnabled,false);assert.equal(off.recoveryKeys,null);
  const unset=buildConfig({...base});
  assert.equal(unset.recoveryEnabled,false);
  const on=buildConfig({...base,RECOVERY_ENABLED:'true',RECOVERY_KEY_FILE:file('startup-valid.json',good())});
  assert.equal(on.recoveryEnabled,true);assert.equal(on.recoveryKeys.activeKeyId,'v1');assert.equal(on.recoveryKeys.keys.get('v1').length,32);
});
