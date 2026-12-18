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
