import {randomBytes} from 'node:crypto';
import {open} from 'node:fs/promises';
import {resolve} from 'node:path';
import {loadRecoveryKeys} from '../src/recovery/crypto.js';

// Explicit local CLI operation only. Never prints key bytes or overwrites a file.
const args=process.argv.slice(2),at=args.indexOf('--out');
const path=resolve(at>=0?args[at+1]||'.recovery-keys.json':'.recovery-keys.json');
const idAt=args.indexOf('--id'),id=idAt>=0?args[idAt+1]:'v1';
if(!/^[A-Za-z0-9_-]{1,32}$/.test(id||'')||['__proto__','prototype','constructor'].includes(id)) throw new Error('Invalid key ID');
const fromAt=args.indexOf('--from'),source=fromAt>=0?args[fromAt+1]:null;
let keys={};
if(source) {
  const prior=loadRecoveryKeys({RECOVERY_KEY_FILE:resolve(source)});
  keys=Object.fromEntries([...prior.keys].map(([key,value])=>[key,value.toString('base64')]));
  if(Object.hasOwn(keys,id)) throw new Error('Key ID already exists; use a new ID when rotating');
  if(Object.keys(keys).length>=32) throw new Error('Keyring limit reached; retain required old keys in a separate protected archive');
}
keys[id]=randomBytes(32).toString('base64');
let fd;
try {
  fd=await open(path,'wx',0o600);
  await fd.writeFile(JSON.stringify({activeKeyId:id,keys},null,2)+'\n');
  await fd.sync();
  console.log('Private recovery keyring created. Store a separate protected copy; losing its keys makes backups unreadable.');
} finally {await fd?.close();}
