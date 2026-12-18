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
