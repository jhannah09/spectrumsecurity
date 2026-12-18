import { readFile,readdir } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { getPool, closePool } from './db.js';
// Delimit only outside comments and quoted literals. Dumped comments and SQL
// strings may contain semicolons; blindly splitting can corrupt migrations.
export function splitSqlStatements(sql) {
  const statements=[];let text='',quote=null,line=false,block=false;
  for(let i=0;i<sql.length;i++) {
    const char=sql[i],next=sql[i+1];
    if(line) {if(char==='\n') {line=false;text+='\n';}continue;}
    if(block) {if(char==='*'&&next==='/') {block=false;i++;text+=' ';}continue;}
    if(quote) {
      text+=char;
      if(char==='\\'&&next!==undefined) {text+=next;i++;}
      else if(char===quote) {if(next===quote) {text+=next;i++;}else quote=null;}
      continue;
    }
    if(char==='-'&&next==='-'&&(/\s/.test(sql[i+2]||' '))) {line=true;i++;continue;}
    if(char==='#') {line=true;continue;}
    if(char==='/'&&next==='*') {block=true;i++;continue;}
    if(['\'', '"', '`'].includes(char)) {quote=char;text+=char;continue;}
    if(char===';') {if(text.trim()) statements.push(text.trim());text='';continue;}
    text+=char;
  }
  if(quote||block) throw new Error('Unterminated SQL quote or comment');
  if(text.trim()) statements.push(text.trim());
  if(statements.some(statement=>/^DELIMITER\b/im.test(statement))) throw new Error('DELIMITER migrations are not supported');
  return statements;
}
export async function runMigrations(db,directory=new URL('../migrations/',import.meta.url)) {
  const [[lock]]=await db.execute("SELECT GET_LOCK('sentinel:migrations', 10) AS acquired");
  if (Number(lock.acquired)!==1) throw new Error('Another migration runner holds the schema lock');
  try {
    await db.query(`CREATE TABLE IF NOT EXISTS schema_migrations (
      filename VARCHAR(100) NOT NULL PRIMARY KEY, checksum CHAR(64) NOT NULL,
      applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB`);
    const files=(await readdir(directory)).filter(name=>/^\d+_[\w-]+\.sql$/.test(name)).sort();
    for (const filename of files) {
      const sql=await readFile(new URL(filename,directory),'utf8');
      const checksum=createHash('sha256').update(sql).digest('hex');
      const [[applied]]=await db.execute('SELECT checksum FROM schema_migrations WHERE filename=?',[filename]);
      if (applied) {
        if (applied.checksum!==checksum) throw new Error(`Applied migration changed: ${filename}`);
        continue;
      }
      // MariaDB DDL is not transactional. Shipped CREATE IF NOT EXISTS and
      // additive ALTER IF NOT EXISTS statements can be retried after interruption.
      for (const statement of splitSqlStatements(sql)) await db.query(statement);
      await db.execute('INSERT INTO schema_migrations (filename,checksum) VALUES (?,?)',[filename,checksum]);
    }
  } finally { await db.execute("SELECT RELEASE_LOCK('sentinel:migrations')"); }
}
if (process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href) {
  let db;
  try { db=await getPool().getConnection(); await runMigrations(db); console.log('MariaDB migrations applied successfully'); }
  finally { db?.release(); await closePool(); }
}
