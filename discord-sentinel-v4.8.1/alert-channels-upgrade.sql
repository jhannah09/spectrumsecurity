-- Select your dedicated target database before import. No database is created or selected here.
-- Stop the old bot and back up existing data. Additive, rerunnable MariaDB schema.
-- Then run npm run migrate with temporary DDL privileges to establish migration checksums.

-- Phase 2 alert-channel upgrade for MariaDB 10.4+.
-- Import into your EXISTING sentinel database; does not drop or replace existing data.
CREATE TABLE IF NOT EXISTS guild_alert_channels (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  category VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  channel_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (guild_id,category,channel_id),
  KEY idx_guild_alerts (guild_id,category),
  CONSTRAINT ck_alert_category CHECK (category IN ('all','raid','spam','verification','join'))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Preserve existing Phase 2 /security alerts settings as an all-events route.
-- INSERT IGNORE makes this safe to rerun.
INSERT IGNORE INTO guild_alert_channels (guild_id,category,channel_id)
SELECT guild_id,'all',alert_channel_id FROM guild_security WHERE alert_channel_id IS NOT NULL;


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

