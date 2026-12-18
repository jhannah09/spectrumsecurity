CREATE TABLE IF NOT EXISTS recovery_snapshots (
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  label VARCHAR(100) NOT NULL,
  created_ms BIGINT UNSIGNED NOT NULL,
  key_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  payload MEDIUMBLOB NOT NULL,
  summary JSON NOT NULL,
  KEY idx_snapshot_guild (guild_id,created_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS recovery_restore_plans (
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  snapshot_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  safety_snapshot_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'draft',
  created_ms BIGINT UNSIGNED NOT NULL,
  expires_ms BIGINT UNSIGNED NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  payload MEDIUMBLOB NOT NULL,
  reference_report JSON NULL,
  KEY idx_plan_guild (guild_id,created_ms),
  KEY idx_plan_active (guild_id,status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS recovery_restore_actions (
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  plan_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  ordinal INT UNSIGNED NOT NULL,
  kind VARCHAR(32) NOT NULL,
  old_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  target_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  status VARCHAR(24) NOT NULL,
  last_error VARCHAR(300) NULL,
  details JSON NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  UNIQUE KEY uq_plan_ordinal (plan_id,ordinal),
  KEY idx_action_guild (guild_id,plan_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS recovery_restore_mappings (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  plan_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  object_kind VARCHAR(16) NOT NULL,
  old_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  new_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  status VARCHAR(24) NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (plan_id,object_kind,old_id),
  KEY idx_mapping_guild (guild_id,plan_id)
) ENGINE=InnoDB;
