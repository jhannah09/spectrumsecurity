CREATE TABLE IF NOT EXISTS managed_automod_rules (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  slot ENUM('mentions','spam','language') NOT NULL,
  rule_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  status ENUM('planned','running','active','review','disabled') NOT NULL DEFAULT 'planned',
  definition JSON NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (guild_id,slot),
  UNIQUE KEY uq_managed_automod_rule (guild_id,rule_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
