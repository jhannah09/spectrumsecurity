ALTER TABLE guild_security ADD COLUMN IF NOT EXISTS raid_mode ENUM('observe','enforce') NOT NULL DEFAULT 'observe';
ALTER TABLE raid_states MODIFY COLUMN status ENUM('planned','active','degraded','ended','observed') NOT NULL DEFAULT 'ended';
