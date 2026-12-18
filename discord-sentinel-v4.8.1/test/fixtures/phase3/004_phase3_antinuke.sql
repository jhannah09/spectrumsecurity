-- Phase 3 (MariaDB 10.4+): safe, additive, rerunnable after Phase 1/2/alerts migrations.
ALTER TABLE guild_security
  ADD COLUMN IF NOT EXISTS nuke_enabled TINYINT(1) NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS nuke_mode ENUM('monitor','contain') NOT NULL DEFAULT 'monitor',
  ADD COLUMN IF NOT EXISTS nuke_window_seconds INT NOT NULL DEFAULT 30,
  ADD COLUMN IF NOT EXISTS nuke_alert_score INT NOT NULL DEFAULT 8,
  ADD COLUMN IF NOT EXISTS nuke_contain_score INT NOT NULL DEFAULT 16;

CREATE TABLE IF NOT EXISTS guild_log_channels (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  category VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  channel_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  parent_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY(guild_id,category),
  CONSTRAINT ck_log_channel_category CHECK (category IN ('raid','spam','verification','join','antinuke'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Widen the prior alert-routing category constraint to allow 'antinuke'.
-- Previously set guild_alert_channels.ck_alert_category on Phase 2 alert upgrade.
ALTER TABLE guild_alert_channels DROP CONSTRAINT IF EXISTS ck_alert_category;
ALTER TABLE guild_alert_channels ADD CONSTRAINT ck_alert_category
  CHECK (category IN ('all','raid','spam','verification','join','antinuke'));

CREATE TABLE IF NOT EXISTS antinuke_trusted_users (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  user_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  added_by VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (guild_id,user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS antinuke_events (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  entry_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  executor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  target_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  kind VARCHAR(48) NOT NULL,
  weight SMALLINT UNSIGNED NOT NULL,
  occurred_ms BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY(guild_id,entry_id),
  KEY idx_nuke_actor_window(guild_id,executor_id,occurred_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS antinuke_incidents (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  executor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  status ENUM('alerted','pending','contained','degraded') NOT NULL DEFAULT 'alerted',
  last_kind VARCHAR(48) NOT NULL,
  score INT NOT NULL DEFAULT 0,
  event_count INT NOT NULL DEFAULT 0,
  expires_ms BIGINT UNSIGNED NOT NULL,
  removed_roles_json LONGTEXT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY(guild_id,executor_id),
  KEY idx_nuke_incident_expiry(expires_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
