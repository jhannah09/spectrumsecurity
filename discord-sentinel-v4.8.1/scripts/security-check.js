/** Local source hygiene only; not a malware scanner or a credential revoker. */
import { existsSync, constants } from 'node:fs';
import { readFile, readdir, open, realpath, lstat } from 'node:fs/promises';
import { join, resolve, relative, sep } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { redactSecrets } from '../src/core/secrets.js';

const SECRET_NAMES = ['DISCORD_TOKEN','DISCORD_OAUTH_CLIENT_SECRET','MYSQL_PASSWORD','MYSQL_ROOT_PASSWORD','TURNSTILE_SECRET_KEY','RECOVERY_KEYS_JSON'];
const SKIP_DIRECTORIES = new Set(['node_modules','.git','.codex','.agents','coverage','dist','build','vendor','output','attachments']);
const PUBLIC_TEST_KEY = /^[123]x0{18,}(?:AA)?$/;
const SAMPLE_ENV = /^\.env(?:\.[\w-]+)*\.example$/;
const TEXT_FILE = /\.(?:[cm]?js|ts|sql|json|md|txt|ya?ml|toml|ini|conf|sh|ps1|html)$/i;

export async function checkSecurityHygiene({root=process.cwd(),env=process.env,maxFiles=5000,maxBytes=20*1024*1024,maxFileBytes=2*1024*1024,maxDepth=12}={}) {
  for(const [name,value] of Object.entries({maxFiles,maxBytes,maxFileBytes,maxDepth})) {
    if(!Number.isSafeInteger(value)||value<1) throw new Error(`Invalid scan limit: ${name}`);
  }
  const base=await realpath(root);
  const secrets=SECRET_NAMES.map(key=>({key,value:env[key]})).filter(secret=>typeof secret.value==='string'
    && secret.value.length && !/^(?:replace_|CHANGE_|your[_-])/i.test(secret.value) && !PUBLIC_TEST_KEY.test(secret.value));
  const findings=[];
  const report=message=>findings.push(redactSecrets(message,secrets.map(secret=>secret.value)));
  for(const secret of secrets) if(secret.value.length<8) report(`Configured ${secret.key} is shorter than eight characters; use a strong secret and rerun the scan.`);
  let filesScanned=0,bytesScanned=0,truncated=false;
  const ownScript=resolve(base,'scripts/security-check.js');
  const within=path=>{const part=relative(base,path);return part!== '..' && !part.startsWith(`..${sep}`);};
  async function scan(directory,depth) {
    if(truncated) return;
    if(depth>maxDepth) {report('Source scan depth limit reached; scan is incomplete.');truncated=true;return;}
    const entries=await readdir(directory,{withFileTypes:true});
    entries.sort((a,b)=>a.name.localeCompare(b.name));
    for(const entry of entries) {
      if(truncated) return;
      const path=resolve(directory,entry.name);
      if(!within(path)||entry.isSymbolicLink()) continue;
      if(entry.isDirectory()) {
        if(!SKIP_DIRECTORIES.has(entry.name)) await scan(path,depth+1);
        continue;
      }
      if(!entry.isFile()||path===ownScript) continue;
      if(entry.name==='.env'||(entry.name.startsWith('.env.')&&!SAMPLE_ENV.test(entry.name))) continue;
      if(/^\.recovery-keys.*\.json$|\.recovery-keys\.json$|\.sentinel-snapshot\.json$/.test(entry.name)) continue;
      if(!TEXT_FILE.test(entry.name)&&!SAMPLE_ENV.test(entry.name)&&!['Dockerfile','.gitignore','.dockerignore'].includes(entry.name)) continue;
      // Do not follow a final-component symlink even if a file changed after
      // readdir. Read a bounded buffer instead of trusting a mutable file size.
      const resolved=await realpath(path);
      if(!within(resolved)) continue;
      let handle;
      try {handle=await open(path,constants.O_RDONLY|(constants.O_NOFOLLOW||0));}
      catch(error) {if(error.code==='ELOOP')continue;throw error;}
      let content,bytesRead;
      try {
        const stat=await handle.stat();
        if(!stat.isFile()) continue;
        if(stat.size>maxFileBytes) {report(`File too large for the source scan: ${relative(base,path)}; scan is incomplete.`);continue;}
        if(filesScanned>=maxFiles||bytesScanned+stat.size>maxBytes) {
          report('Source scan file/byte limit reached; scan is incomplete.');truncated=true;return;
        }
        const buffer=Buffer.alloc(Math.min(maxFileBytes,maxBytes-bytesScanned)+1);
        bytesRead=0;
        while(bytesRead<buffer.length) {
          const chunk=await handle.read(buffer,bytesRead,buffer.length-bytesRead,bytesRead);
          if(!chunk.bytesRead)break;
          bytesRead+=chunk.bytesRead;
        }
        if(bytesRead>maxFileBytes||bytesScanned+bytesRead>maxBytes) {
          report('Source file grew beyond the scan byte budget; scan is incomplete.');truncated=true;return;
        }
        content=buffer.subarray(0,bytesRead).toString('utf8');
      } finally {await handle.close();}
      if(content===undefined) continue;
      filesScanned++;bytesScanned+=bytesRead;
      for(const secret of secrets) if(secret.value.length>=8&&content.includes(secret.value)) {
        report(`${secret.key} appears in ${relative(base,path)} (value not printed).`);
      }
    }
  }
  await scan(base,0);
  let ignore='';
  try {
    const path=join(base,'.gitignore'),stat=await lstat(path);
    if(!stat.isFile()||stat.isSymbolicLink()||stat.size>maxFileBytes)throw new Error('Unsafe ignore file');
    const handle=await open(path,constants.O_RDONLY|(constants.O_NOFOLLOW||0));
    try {ignore=await handle.readFile('utf8');}finally {await handle.close();}
  }
  catch {report('Missing readable .gitignore.');}
  const patterns=new Set(ignore.split(/\r?\n/).map(line=>line.trim()));
  for(const pattern of ['.env','.env.*','!.env.example','!.env.localhost.example']) {
    if(!patterns.has(pattern)) report(`.gitignore must contain ${pattern}.`);
  }
  return {ok:findings.length===0,findings,filesScanned,bytesScanned,configuredSecrets:secrets.length};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
  if(existsSync('.env')&&process.loadEnvFile) process.loadEnvFile('.env');
  try {
    const result=await checkSecurityHygiene();
    for(const message of result.findings) console.error(`FAIL: ${message}`);
    if(existsSync('.env')&&!result.configuredSecrets) console.warn('WARN: No nonplaceholder secrets were configured; the scan cannot identify unknown credentials.');
    console.log(result.ok?`Security hygiene checks passed (${result.filesScanned} files). Run npm audit separately.`:'Security hygiene check failed.');
    process.exitCode=result.ok?0:1;
  } catch(error) {
    console.error(`Security hygiene check could not finish: ${redactSecrets(error.message)}`);
    process.exitCode=1;
  }
}
