-- Durable private log-channel creation plans; never adopt unknown objects by name.
ALTER TABLE guild_alert_channels DROP CONSTRAINT IF EXISTS ck_alert_category;
ALTER TABLE guild_alert_channels ADD CONSTRAINT ck_alert_category CHECK
  (category IN ('all','raid','spam','verification','join','antinuke','moderation','ban','quarantine','unban','detection'));
ALTER TABLE guild_log_channels DROP CONSTRAINT IF EXISTS ck_log_channel_category;
ALTER TABLE guild_log_channels ADD CONSTRAINT ck_log_channel_category CHECK
  (category IN ('raid','spam','verification','join','antinuke','moderation','ban','quarantine','unban','detection'));

CREATE TABLE IF NOT EXISTS guild_log_channel_plans (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  category VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  owner_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'planned',
  channel_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  parent_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  last_error VARCHAR(300) NULL,
  created_ms BIGINT UNSIGNED NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (guild_id,category),
  UNIQUE KEY uq_log_creation_id (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
