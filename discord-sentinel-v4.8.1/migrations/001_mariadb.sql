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
