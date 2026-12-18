import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp,writeFile,mkdir,rm,symlink } from 'node:fs/promises';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { checkSecurityHygiene } from '../scripts/security-check.js';

const ignore='.env\n.env.*\n!.env.example\n!.env.localhost.example\n';
async function fixture(t) {
  const root=await mkdtemp(join(tmpdir(),'sentinel-hygiene-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  await writeFile(join(root,'.gitignore'),ignore);
  return root;
}
const env={DISCORD_TOKEN:'fixture-private-discord-token',TURNSTILE_SECRET_KEY:'1x0000000000000000000000000000000AA'};

test('hygiene scans root documentation, SQL exports and sample environment files',async t=>{
  const root=await fixture(t);
  await writeFile(join(root,'README.md'),env.DISCORD_TOKEN);
  await writeFile(join(root,'upgrade.sql'),env.DISCORD_TOKEN);
  await writeFile(join(root,'.env.localhost.example'),'DISCORD_TOKEN='+env.DISCORD_TOKEN);
  const result=await checkSecurityHygiene({root,env});
  assert.equal(result.ok,false);assert.equal(result.findings.length,3);
  for(const name of ['README.md','upgrade.sql','.env.localhost.example']) assert.ok(result.findings.some(f=>f.includes(name)));
  assert.equal(JSON.stringify(result).includes(env.DISCORD_TOKEN),false);
});
test('hygiene skips actual environments, dependencies, archives, own script and symlinks',async t=>{
  const root=await fixture(t),outside=await fixture(t);
  for(const name of ['.env','.env.production','bundle.zip']) await writeFile(join(root,name),env.DISCORD_TOKEN);
  await mkdir(join(root,'node_modules'));await writeFile(join(root,'node_modules','dependency.js'),env.DISCORD_TOKEN);
  await mkdir(join(root,'scripts'));await writeFile(join(root,'scripts','security-check.js'),env.DISCORD_TOKEN);
  await writeFile(join(outside,'secret.md'),env.DISCORD_TOKEN);
  try {
    await symlink(outside,join(root,'outside'));
    await symlink(join(outside,'secret.md'),join(root,'leak.md'));
    await symlink(root,join(root,'cycle'));
  } catch(error) {
    if(error.code==='EPERM'||error.code==='EACCES') return t.skip('This Windows environment does not allow creating symlinks.');
    throw error;
  }
  const result=await checkSecurityHygiene({root,env});
  assert.equal(result.ok,true);assert.equal(result.configuredSecrets,1);assert.equal(result.filesScanned,1);
});
test('official Turnstile test credentials are public fixture values, not source leaks',async t=>{
  const root=await fixture(t);
  await writeFile(join(root,'.env.localhost.example'),'TURNSTILE_SECRET_KEY='+env.TURNSTILE_SECRET_KEY);
  const result=await checkSecurityHygiene({root,env:{TURNSTILE_SECRET_KEY:env.TURNSTILE_SECRET_KEY}});
  assert.equal(result.ok,true);assert.equal(result.configuredSecrets,0);
});
test('missing environment ignore patterns and weak configured credentials fail the scan',async t=>{
  const root=await fixture(t);await writeFile(join(root,'.gitignore'),'.env\n');
  const result=await checkSecurityHygiene({root,env:{MYSQL_PASSWORD:'weak'}});
  assert.equal(result.ok,false);assert.ok(result.findings.some(f=>f.includes('shorter than eight')));
  assert.ok(result.findings.some(f=>f.includes('.env.*')));assert.equal(JSON.stringify(result).includes('weak'),false);
});
test('file and byte budgets explicitly report incomplete scanning',async t=>{
  const root=await fixture(t);await writeFile(join(root,'a.md'),'text');await writeFile(join(root,'b.md'),'text');
  assert.equal((await checkSecurityHygiene({root,env:{},maxFiles:1})).ok,false);
  assert.equal((await checkSecurityHygiene({root,env:{},maxBytes:1})).ok,false);
  assert.equal((await checkSecurityHygiene({root,env:{},maxFileBytes:1})).ok,false);
  await assert.rejects(checkSecurityHygiene({root,env:{},maxDepth:0}),/Invalid scan limit/);
});
