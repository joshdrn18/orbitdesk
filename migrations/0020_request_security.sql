CREATE TABLE IF NOT EXISTS request_rate_limits (bucket_key TEXT PRIMARY KEY, hits INTEGER NOT NULL DEFAULT 1, expires_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_request_rate_limits_expiry ON request_rate_limits(expires_at);
CREATE INDEX IF NOT EXISTS idx_workspace_members_user ON workspace_members(user_id,workspace_id);
CREATE INDEX IF NOT EXISTS idx_analytics_resource_owner_type ON analytics_events(resource_id,user_id,event_type);
