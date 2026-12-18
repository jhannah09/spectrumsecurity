CREATE TABLE IF NOT EXISTS panic_states (
 guild_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
 run_id CHAR(36) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 status ENUM('applying','active','ended','review') NOT NULL,
 payload MEDIUMTEXT NOT NULL,
 actor_id VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
 updated_ms BIGINT UNSIGNED NOT NULL,
 FOREIGN KEY (guild_id) REFERENCES defense_guilds(guild_id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
