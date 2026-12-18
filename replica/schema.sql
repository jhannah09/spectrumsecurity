-- Apply after Sentinel migrations 001-014 with a migration-only account.
-- MariaDB, InnoDB. Existing defense_guilds owns the tenant identity.
SET time_zone = '+00:00';

CREATE TABLE sentinel_policies (
  id CHAR(36) NOT NULL DEFAULT (UUID()),
  guild_id VARCHAR(32) NOT NULL,
  feature ENUM('backup','automod','webhook','chain','heat','quarantine') NOT NULL,
  revision INT UNSIGNED NOT NULL CHECK (revision > 0),
  author_id VARCHAR(32) NOT NULL,
  mode ENUM('off','observe','enforce') NOT NULL DEFAULT 'observe',
  settings JSON NOT NULL CHECK (JSON_TYPE(settings) = 'OBJECT'),
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE (guild_id,feature,revision),
  UNIQUE (guild_id,id),
  FOREIGN KEY (guild_id) REFERENCES defense_guilds(guild_id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

CREATE TABLE sentinel_chain_steps (
  id CHAR(36) NOT NULL DEFAULT (UUID()),
  guild_id VARCHAR(32) NOT NULL,
  policy_id CHAR(36) NOT NULL,
  ordinal TINYINT UNSIGNED NOT NULL CHECK (ordinal BETWEEN 1 AND 8),
  action ENUM('warn','timeout','quarantine','kick','ban') NOT NULL,
  min_strikes SMALLINT UNSIGNED NOT NULL CHECK (min_strikes BETWEEN 1 AND 100),
  delay_seconds INT UNSIGNED NOT NULL DEFAULT 0 CHECK (delay_seconds <= 604800),
  duration_seconds INT UNSIGNED NULL,
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE (guild_id,policy_id,ordinal),
  CHECK ((action='timeout' AND duration_seconds IS NOT NULL AND duration_seconds BETWEEN 1 AND 2419200)
    OR (action<>'timeout' AND duration_seconds IS NULL)),
  FOREIGN KEY (guild_id,policy_id) REFERENCES sentinel_policies(guild_id,id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

CREATE TABLE sentinel_jobs (
  id CHAR(36) NOT NULL DEFAULT (UUID()),
  guild_id VARCHAR(32) NOT NULL,
  policy_id CHAR(36) NOT NULL,
  event_key CHAR(64) NOT NULL,
  kind ENUM('snapshot','restore','sync','revoke','punish','review') NOT NULL,
  step_no TINYINT UNSIGNED NOT NULL DEFAULT 0,
  subject_id VARCHAR(32) NOT NULL,
  membership_ms BIGINT UNSIGNED NULL,
  requested_by VARCHAR(32) NOT NULL,
  status ENUM('queued','running','done','cancelled','failed','review') NOT NULL DEFAULT 'queued',
  due_at DATETIME(3) NOT NULL,
  details JSON NOT NULL,
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  PRIMARY KEY (id),
  UNIQUE (guild_id,kind,event_key,step_no),
  KEY due_jobs (status,due_at),
  KEY guild_history (guild_id,created_at),
  KEY guild_policy (guild_id,policy_id),
  CHECK ((kind='punish' AND step_no BETWEEN 1 AND 8 AND membership_ms IS NOT NULL)
    OR (kind<>'punish' AND step_no=0)),
  FOREIGN KEY (guild_id,policy_id) REFERENCES sentinel_policies(guild_id,id) ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

-- Verification can be enabled independently of defense setup.
-- Generate id in the bot with crypto.randomUUID() before insertion.
CREATE TABLE IF NOT EXISTS sentinel_verification_cases (
  id CHAR(36) NOT NULL,
  guild_id VARCHAR(32) NOT NULL,
  user_id VARCHAR(32) NOT NULL,
  membership_ms BIGINT UNSIGNED NOT NULL,
  session_id CHAR(36) NOT NULL,
  stage ENUM('challenge','provider','grant','hold') NOT NULL,
  status ENUM('open','resolved','superseded') NOT NULL DEFAULT 'open',
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  expires_at DATETIME(3) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY one_case_per_session (guild_id,user_id,session_id),
  KEY case_queue (guild_id,status,created_at,id),
  KEY purge_cases (expires_at),
  CHECK (expires_at > created_at),
  FOREIGN KEY (guild_id) REFERENCES guild_security(guild_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;


-- Runtime automation and owner-confirmed panic state from migrations 015–016.
CREATE TABLE IF NOT EXISTS spectrum_automation (
 guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 owner_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 enabled TINYINT UNSIGNED NOT NULL DEFAULT 0,
 baseline CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NULL,
 captured_ms BIGINT UNSIGNED NOT NULL DEFAULT 0,
 revision BIGINT UNSIGNED NOT NULL DEFAULT 1,
 FOREIGN KEY (guild_id) REFERENCES defense_guilds(guild_id) ON DELETE CASCADE,
 FOREIGN KEY (baseline) REFERENCES recovery_snapshots(id) ON DELETE SET NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS spectrum_baselines (
 guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 snapshot_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 KEY by_guild(guild_id),
 FOREIGN KEY (snapshot_id) REFERENCES recovery_snapshots(id) ON DELETE CASCADE
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS spectrum_rollbacks (
 guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 target_id VARCHAR(32) NOT NULL,
 event_id VARCHAR(32) NOT NULL,
 plan_id CHAR(36),
 status ENUM('running','completed','review') NOT NULL,
 created_ms BIGINT UNSIGNED NOT NULL,
 PRIMARY KEY(guild_id,target_id),
 KEY review_queue(guild_id,status,created_ms),
 FOREIGN KEY (guild_id) REFERENCES defense_guilds(guild_id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS panic_states (
 guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
 run_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 status ENUM('applying','active','ended','review') NOT NULL,
 payload MEDIUMTEXT NOT NULL,
 actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 updated_ms BIGINT UNSIGNED NOT NULL,
 FOREIGN KEY (guild_id) REFERENCES defense_guilds(guild_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
