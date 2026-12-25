CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    os_info TEXT NOT NULL,
    ip_addr TEXT NOT NULL,
    eps REAL NOT NULL DEFAULT 0.0,
    last_seen TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ONLINE'
);

CREATE INDEX IF NOT EXISTS idx_agents_last_seen ON agents(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_agents_status ON agents(status);

ALTER TABLE events ADD COLUMN agent_id TEXT;
CREATE INDEX IF NOT EXISTS idx_events_agent_id ON events(agent_id);

CREATE TABLE IF NOT EXISTS quarantined_ips (
    ip TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    added_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_quarantined_ips_created_at ON quarantined_ips(created_at DESC);
