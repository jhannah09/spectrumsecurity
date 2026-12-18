-- Delete only the scored spam evidence; the member action remains independent.
ALTER TABLE guild_security
  ADD COLUMN IF NOT EXISTS spam_delete_messages TINYINT(1) NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS spam_cleanup_jobs (
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  fingerprint CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  membership_ms BIGINT UNSIGNED NOT NULL,
  triggered_ms BIGINT UNSIGNED NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'planned',
  payload JSON NOT NULL,
  result JSON NULL,
  created_ms BIGINT UNSIGNED NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  last_error VARCHAR(300) NULL,
  UNIQUE KEY uq_spam_cleanup_evidence (guild_id,fingerprint),
  KEY idx_cleanup_pending (status,updated_ms),
  KEY idx_cleanup_guild (guild_id,created_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
