-- Per-task noise profile (#7): overrides the global noise_profile setting for
-- one task's egress pacing and prompt guidance. '' (default) = follow the
-- global profile, so existing tasks keep the current behavior unchanged.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS noise_profile TEXT NOT NULL DEFAULT '';