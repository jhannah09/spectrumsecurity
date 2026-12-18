-- Select your dedicated database before import. No database is created or selected here.
-- Stop the old bot and back up existing data before applying this additive MariaDB upgrade.
-- Run npm run migrate afterward with temporary DDL permissions to establish checksums.

-- Requires MariaDB 10.4+ (recommended: 10.6+ or 11.4 LTS). All tables use InnoDB.
CREATE TABLE IF NOT EXISTS guild_security (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  enabled TINYINT(1) NOT NULL DEFAULT 0,
  unverified_role_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  verified_role_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  verification_channel_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  min_account_age_days INT NOT NULL DEFAULT 0,
  captcha_timeout_seconds INT NOT NULL DEFAULT 900,
  captcha_max_attempts INT NOT NULL DEFAULT 5,
  captcha_reissue_cooldown_seconds INT NOT NULL DEFAULT 30,
  auto_protect_new_channels TINYINT(1) NOT NULL DEFAULT 0,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT unique_gate_roles CHECK (unverified_role_id <> verified_role_id),
  CONSTRAINT valid_age CHECK (min_account_age_days BETWEEN 0 AND 365),
  CONSTRAINT valid_timeout CHECK (captcha_timeout_seconds BETWEEN 60 AND 1200),
  CONSTRAINT valid_attempts CHECK (captcha_max_attempts BETWEEN 1 AND 10)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS captcha_sessions (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  user_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  session_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  ticket_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  browser_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NULL,
  attempts INT NOT NULL DEFAULT 0,
  status ENUM('pending','validating','granting','verified','locked','expired') NOT NULL DEFAULT 'pending',
  issued_ms BIGINT UNSIGNED NOT NULL,
  expires_ms BIGINT UNSIGNED NOT NULL,
  locked_until_ms BIGINT UNSIGNED NULL,
  validating_since_ms BIGINT UNSIGNED NULL,
  validation_nonce CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
  last_error VARCHAR(200) NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (guild_id,user_id),
  UNIQUE KEY uq_ticket (ticket_hash),
  UNIQUE KEY uq_browser (browser_hash),
  KEY idx_granting (status,updated_ms),
  KEY idx_expiry (status,expires_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS oauth_states (
  state_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  nonce_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  ticket_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  expires_ms BIGINT UNSIGNED NOT NULL,
  KEY idx_oauth_expiry (expires_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS security_events (
  id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  event_type VARCHAR(64) NOT NULL,
  details JSON NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_guild_events (guild_id,created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Phase 2 upgrade for existing MariaDB installations, compatible with MariaDB 10.4+.
-- Run using npm run migrate, or import ONLY this file into the existing sentinel database.
ALTER TABLE guild_security
  ADD COLUMN IF NOT EXISTS raid_enabled TINYINT(1) NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS raid_join_threshold INT NOT NULL DEFAULT 10,
  ADD COLUMN IF NOT EXISTS raid_young_threshold INT NOT NULL DEFAULT 5,
  ADD COLUMN IF NOT EXISTS raid_window_seconds INT NOT NULL DEFAULT 10,
  ADD COLUMN IF NOT EXISTS raid_young_age_days INT NOT NULL DEFAULT 3,
  ADD COLUMN IF NOT EXISTS raid_duration_seconds INT NOT NULL DEFAULT 300,
  ADD COLUMN IF NOT EXISTS spam_enabled TINYINT(1) NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS spam_threshold INT NOT NULL DEFAULT 12,
  ADD COLUMN IF NOT EXISTS spam_window_seconds INT NOT NULL DEFAULT 8,
  ADD COLUMN IF NOT EXISTS spam_action ENUM('log','timeout') NOT NULL DEFAULT 'log',
  ADD COLUMN IF NOT EXISTS alert_channel_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL;

CREATE TABLE IF NOT EXISTS raid_states (
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  status ENUM('active','degraded','ended') NOT NULL DEFAULT 'ended',
  expires_ms BIGINT UNSIGNED NOT NULL DEFAULT 0,
  pause_owned TINYINT(1) NOT NULL DEFAULT 0,
  expected_invites_until_ms BIGINT UNSIGNED NULL,
  reason VARCHAR(100) NOT NULL DEFAULT 'unknown',
  triggered_by VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  KEY idx_raid_expiry (status,expires_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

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

-- Existing unbound challenges must be reissued.
ALTER TABLE captcha_sessions ADD COLUMN IF NOT EXISTS membership_ms BIGINT UNSIGNED NULL;

ALTER TABLE guild_security ADD COLUMN IF NOT EXISTS raid_mode ENUM('observe','enforce') NOT NULL DEFAULT 'observe';
ALTER TABLE raid_states MODIFY COLUMN status ENUM('planned','active','degraded','ended','observed') NOT NULL DEFAULT 'ended';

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

CREATE TABLE IF NOT EXISTS defense_bot_actions (
  id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  incident_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  status VARCHAR(24) NOT NULL DEFAULT 'planned',
  last_error VARCHAR(200) NULL,
  created_ms BIGINT UNSIGNED NOT NULL,
  updated_ms BIGINT UNSIGNED NOT NULL,
  UNIQUE KEY uq_incident_bot_ban (guild_id,incident_id),
  KEY idx_bot_action_audit (guild_id,actor_id,status,updated_ms)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Preserve existing log/timeout selections while adding the explicit spam-ban response.
ALTER TABLE guild_security
  MODIFY COLUMN spam_action ENUM('log','timeout','ban') NOT NULL DEFAULT 'log';

-- Add decaying spam-score settings without changing an existing response choice.
ALTER TABLE guild_security
  ADD COLUMN IF NOT EXISTS spam_score_threshold INT NOT NULL DEFAULT 100,
  ADD COLUMN IF NOT EXISTS spam_score_window_seconds INT NOT NULL DEFAULT 60;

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
