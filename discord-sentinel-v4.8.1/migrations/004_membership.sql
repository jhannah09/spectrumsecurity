-- Existing unbound challenges must be reissued.
ALTER TABLE captcha_sessions ADD COLUMN IF NOT EXISTS membership_ms BIGINT UNSIGNED NULL;
