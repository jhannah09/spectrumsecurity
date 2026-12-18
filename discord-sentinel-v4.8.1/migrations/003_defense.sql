CREATE TABLE IF NOT EXISTS defense_guilds (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  policy JSON NOT NULL,
  hold TINYINT(1) NOT NULL DEFAULT 0,
  updated_ms BIGINT UNSIGNED NOT NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS defense_events (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  event_id VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  kind VARCHAR(40) NOT NULL,
  occurred_ms BIGINT UNSIGNED NOT NULL,
  payload JSON NOT NULL,
  PRIMARY KEY (guild_id,event_id),
  KEY idx_defense_window (guild_id,occurred_ms)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS defense_incidents (
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  rule_id VARCHAR(64) NOT NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  scope_key VARCHAR(100) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  mode VARCHAR(16) NOT NULL,
  evidence JSON NOT NULL,
  status VARCHAR(20) NOT NULL DEFAULT 'open',
  created_ms BIGINT UNSIGNED NOT NULL,
  resolved_ms BIGINT UNSIGNED NULL,
  KEY idx_open_incident (guild_id,scope_key,status),
  KEY idx_recent_incident (guild_id,created_ms)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS defense_actions (
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  incident_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  role_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  snapshot JSON NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'planned',
  last_error VARCHAR(200) NULL,
  created_ms BIGINT UNSIGNED NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  UNIQUE KEY uq_incident_role (incident_id,role_id),
  KEY idx_action_incident (guild_id,incident_id)
) ENGINE=InnoDB;
