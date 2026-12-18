import { readdir } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
async function walk(dir) {
  const files=[];
  for (const entry of await readdir(dir,{withFileTypes:true})) {
    const path=`${dir}/${entry.name}`;
    if (entry.isDirectory()) files.push(...await walk(path));
    else if (path.endsWith('.js')) files.push(path);
  }
  return files;
}
for (const file of [...await walk('src'),...await walk('scripts'),...await walk('test')]) {
  const result=spawnSync(process.execPath,['--check',file],{stdio:'inherit'});
  if (result.status) process.exit(result.status);
}
console.log('All JavaScript syntax checks passed.');
