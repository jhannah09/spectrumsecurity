-- Add decaying spam-score settings without changing an existing response choice.
ALTER TABLE guild_security
  ADD COLUMN IF NOT EXISTS spam_score_threshold INT NOT NULL DEFAULT 100,
  ADD COLUMN IF NOT EXISTS spam_score_window_seconds INT NOT NULL DEFAULT 60;
