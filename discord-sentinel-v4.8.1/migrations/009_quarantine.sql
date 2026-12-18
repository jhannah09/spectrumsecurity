ALTER TABLE guild_security
  ADD COLUMN IF NOT EXISTS quarantine_role_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN IF NOT EXISTS quarantine_channel_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  ADD COLUMN IF NOT EXISTS quarantine_enabled TINYINT(1) NOT NULL DEFAULT 0;

ALTER TABLE guild_security DROP CONSTRAINT IF EXISTS ck_quarantine_distinct;
ALTER TABLE guild_security ADD CONSTRAINT ck_quarantine_distinct CHECK (
  quarantine_role_id IS NULL OR (quarantine_role_id<>unverified_role_id AND quarantine_role_id<>verified_role_id)
);

CREATE TABLE IF NOT EXISTS quarantined_members (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  user_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  case_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  status VARCHAR(24) NOT NULL,
  role_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  member_joined_ms BIGINT UNSIGNED NOT NULL,
  saved_roles JSON NOT NULL,
  journal JSON NOT NULL,
  source VARCHAR(32) NOT NULL,
  created_ms BIGINT UNSIGNED NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (guild_id,user_id),
  KEY idx_quarantine_cases (guild_id,status,updated_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
