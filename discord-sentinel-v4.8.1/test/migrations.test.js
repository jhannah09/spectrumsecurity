import test from 'node:test';
import assert from 'node:assert/strict';
import {splitSqlStatements} from '../src/migrate.js';
import {readFile} from 'node:fs/promises';

test('migration splitting respects quoted semicolons and comments in uploaded SQL',()=>{
  assert.deepEqual(splitSqlStatements("-- selected database; retain data\nCREATE TABLE `a;b` (v TEXT); /* a;b */ INSERT INTO `a;b` VALUES ('x;''y'); # comment;\nSELECT 1;"),
    ['CREATE TABLE `a;b` (v TEXT)',"INSERT INTO `a;b` VALUES ('x;''y')",'SELECT 1']);
});
test('malformed migration scripts fail explicitly rather than applying partial literals',()=>{
  assert.throws(()=>splitSqlStatements("SELECT 'unfinished"),/Unterminated/);
  assert.throws(()=>splitSqlStatements('SELECT 1; /* unfinished'),/Unterminated/);
  assert.throws(()=>splitSqlStatements('DELIMITER $$\nCREATE PROCEDURE p() SELECT 1$$'),/DELIMITER/);
});
test('spam-ban migration adds the response without rewriting the applied Phase 2 enum',async()=>{
  const previous=await readFile(new URL('../migrations/002_phase2_mariadb.sql',import.meta.url),'utf8');
  assert.match(previous,/spam_action ENUM\('log','timeout'\) NOT NULL DEFAULT 'log'/);
  const added=splitSqlStatements(await readFile(new URL('../migrations/011_spam_ban.sql',import.meta.url),'utf8'));
  assert.equal(added.length,1);
  assert.match(added[0],/^ALTER TABLE guild_security\s+MODIFY COLUMN spam_action ENUM\('log','timeout','ban'\) NOT NULL DEFAULT 'log'$/);
  assert.doesNotMatch(added[0],/\bDROP\b|\bTRUNCATE\b|\bDELETE\b|\bUPDATE\b/i);
});
test('spam scoring adds independent conservative defaults without rewriting the existing response migration',async()=>{
  const previous=splitSqlStatements(await readFile(new URL('../migrations/011_spam_ban.sql',import.meta.url),'utf8'));
  assert.deepEqual(previous,["ALTER TABLE guild_security\n  MODIFY COLUMN spam_action ENUM('log','timeout','ban') NOT NULL DEFAULT 'log'"]);
  const added=splitSqlStatements(await readFile(new URL('../migrations/012_spam_scoring.sql',import.meta.url),'utf8'));
  assert.equal(added.length,1);assert.match(added[0],/^ALTER TABLE guild_security\s+ADD COLUMN IF NOT EXISTS spam_score_threshold INT NOT NULL DEFAULT 100,\s+ADD COLUMN IF NOT EXISTS spam_score_window_seconds INT NOT NULL DEFAULT 60$/);
  assert.doesNotMatch(added[0],/\bDROP\b|\bTRUNCATE\b|\bDELETE\b|\bUPDATE\b|\bMODIFY\b/i);
});


test('spam cleanup adds an independent setting and uniquely journaled jobs without rewriting prior scoring',async()=>{
  const previous=splitSqlStatements(await readFile(new URL('../migrations/012_spam_scoring.sql',import.meta.url),'utf8'));
  assert.deepEqual(previous,['ALTER TABLE guild_security\n  ADD COLUMN IF NOT EXISTS spam_score_threshold INT NOT NULL DEFAULT 100,\n  ADD COLUMN IF NOT EXISTS spam_score_window_seconds INT NOT NULL DEFAULT 60']);
  const added=splitSqlStatements(await readFile(new URL('../migrations/013_spam_cleanup.sql',import.meta.url),'utf8'));
  assert.equal(added.length,2);
  assert.match(added[0],/^ALTER TABLE guild_security\s+ADD COLUMN IF NOT EXISTS spam_delete_messages TINYINT\(1\) NOT NULL DEFAULT 1$/);
  assert.match(added[1],/^CREATE TABLE IF NOT EXISTS spam_cleanup_jobs/);
  for(const column of ['fingerprint','guild_id','actor_id','membership_ms','triggered_ms','payload','result','created_ms','updated_ms','last_error'])assert.ok(added[1].includes(column));
  assert.match(added[1],/status VARCHAR\(24\) NOT NULL DEFAULT 'planned'/);
  assert.match(added[1],/UNIQUE KEY uq_spam_cleanup_evidence \(guild_id,fingerprint\)/);
  assert.match(added[1],/KEY idx_cleanup_pending \(status,updated_ms\)/);
  assert.doesNotMatch(added.join('\n'),/\bDROP\b|\bTRUNCATE\b|\bDELETE\b|\bUPDATE\b|\bMODIFY\b/i);
});
