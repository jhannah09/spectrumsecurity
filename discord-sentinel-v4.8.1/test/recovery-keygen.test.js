import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,stat,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {loadRecoveryKeys,sealRecovery,openRecovery} from '../src/recovery/crypto.js';

test('key generation creates private files without printing material, refuses overwrite, and rotation preserves backups',async()=>{
  const directory=await mkdtemp(join(tmpdir(),'sentinel-keygen-'));
  const script=fileURLToPath(new URL('../scripts/recovery-keygen.js',import.meta.url));
  const first=join(directory,'first.json'),second=join(directory,'second.json');
  const run=args=>spawnSync(process.execPath,[script,...args],{encoding:'utf8',cwd:directory});
  try {
    const created=run(['--out',first]);assert.equal(created.status,0,created.stderr);
    const original=JSON.parse(await readFile(first,'utf8'));
    assert.equal(Buffer.from(original.keys.v1,'base64').length,32);
    assert.ok(!created.stdout.includes(original.keys.v1));
    if(process.platform!=='win32') assert.equal((await stat(first)).mode&0o077,0);
    const context={purpose:'snapshot',guildId:'123456789012345678',id:'ca76d2cc-8389-40ca-99e1-a36fb232ab28'};
    const sealed=sealRecovery({value:'private'},context,loadRecoveryKeys({RECOVERY_KEY_FILE:first}));
    assert.notEqual(run(['--out',first]).status,0);
    assert.deepEqual(JSON.parse(await readFile(first,'utf8')),original);
    const rotated=run(['--from',first,'--id','v2','--out',second]);assert.equal(rotated.status,0,rotated.stderr);
    const newer=JSON.parse(await readFile(second,'utf8'));
    assert.equal(newer.activeKeyId,'v2');assert.equal(newer.keys.v1,original.keys.v1);
    assert.notEqual(newer.keys.v2,newer.keys.v1);assert.ok(!rotated.stdout.includes(newer.keys.v2));
    assert.deepEqual(openRecovery(sealed,context,loadRecoveryKeys({RECOVERY_KEY_FILE:second})),{value:'private'});
    assert.notEqual(run(['--from',first,'--id','v1','--out',join(directory,'third.json')]).status,0);
  } finally {await rm(directory,{recursive:true,force:true});}
});
