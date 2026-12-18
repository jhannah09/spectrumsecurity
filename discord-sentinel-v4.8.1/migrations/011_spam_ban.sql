-- Preserve existing log/timeout selections while adding the explicit spam-ban response.
ALTER TABLE guild_security
  MODIFY COLUMN spam_action ENUM('log','timeout','ban') NOT NULL DEFAULT 'log';
