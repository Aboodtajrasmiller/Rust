use crate::error::Result;
use crate::models::AgentRecord;
use crate::storage::Database;
use chrono::{DateTime, Duration, Utc};
use rusqlite::params;

pub const DEFAULT_STALE_AFTER_SECS: i64 = 60;

pub fn upsert_agent(db: &Database, agent: &AgentRecord) -> Result<()> {
    let conn = db.conn();
    conn.execute(
        "INSERT INTO agents (agent_id, hostname, os_info, ip_addr, eps, last_seen, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(agent_id) DO UPDATE SET
             hostname = excluded.hostname,
             os_info = excluded.os_info,
             ip_addr = excluded.ip_addr,
             eps = excluded.eps,
             last_seen = excluded.last_seen,
             status = excluded.status",
        params![
            agent.agent_id,
            agent.hostname,
            agent.os_info,
            agent.ip_addr,
            agent.eps,
            agent.last_seen.to_rfc3339(),
            agent.status,
        ],
    )?;
    Ok(())
}

pub fn record_heartbeat(
    db: &Database,
    agent_id: &str,
    hostname: Option<&str>,
    os_info: Option<&str>,
    ip_addr: Option<&str>,
    eps: f64,
    status: Option<&str>,
) -> Result<AgentRecord> {
    let existing = get_agent_by_id(db, agent_id)?;
    let now = Utc::now();
    let record = AgentRecord {
        agent_id: agent_id.to_string(),
        hostname: hostname
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .or_else(|| existing.as_ref().map(|a| a.hostname.clone()))
            .unwrap_or_else(|| agent_id.to_string()),
        os_info: os_info
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .or_else(|| existing.as_ref().map(|a| a.os_info.clone()))
            .unwrap_or_else(|| "Linux".to_string()),
        ip_addr: ip_addr
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string())
            .or_else(|| existing.as_ref().map(|a| a.ip_addr.clone()))
            .unwrap_or_else(|| "127.0.0.1".to_string()),
        eps: eps.max(0.0),
        last_seen: now,
        status: status
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_ascii_uppercase())
            .unwrap_or_else(|| "ONLINE".to_string()),
    };
    upsert_agent(db, &record)?;
    Ok(record)
}

pub fn mark_stale_agents_offline(db: &Database, stale_after_secs: i64) -> Result<usize> {
    let cutoff = (Utc::now() - Duration::seconds(stale_after_secs.max(1))).to_rfc3339();
    let conn = db.conn();
    let updated = conn.execute(
        "UPDATE agents SET status = 'OFFLINE' WHERE status != 'OFFLINE' AND last_seen < ?1",
        params![cutoff],
    )?;
    Ok(updated)
}

pub fn list_agents(db: &Database, stale_after_secs: i64) -> Result<Vec<AgentRecord>> {
    let _ = mark_stale_agents_offline(db, stale_after_secs)?;
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT agent_id, hostname, os_info, ip_addr, eps, last_seen, status
         FROM agents
         ORDER BY last_seen DESC, agent_id ASC",
    )?;
    let rows = stmt.query_map([], map_agent_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn get_agent_by_id(db: &Database, agent_id: &str) -> Result<Option<AgentRecord>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT agent_id, hostname, os_info, ip_addr, eps, last_seen, status
         FROM agents
         WHERE agent_id = ?1",
    )?;
    let mut rows = stmt.query_map(params![agent_id], map_agent_row)?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}

pub fn delete_agent(db: &Database, agent_id: &str) -> Result<bool> {
    let conn = db.conn();
    let affected = conn.execute("DELETE FROM agents WHERE agent_id = ?1", params![agent_id])?;
    Ok(affected > 0)
}

fn map_agent_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AgentRecord> {
    let ts: String = r.get(5)?;
    let last_seen = DateTime::parse_from_rfc3339(&ts)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now());
    Ok(AgentRecord {
        agent_id: r.get(0)?,
        hostname: r.get(1)?,
        os_info: r.get(2)?,
        ip_addr: r.get(3)?,
        eps: r.get(4)?,
        last_seen,
        status: r.get(6)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Database;

    #[test]
    fn agent_upsert_heartbeat_stale_detection_and_delete() {
        let db = Database::open_in_memory().unwrap();
        let stale_ts = Utc::now() - Duration::seconds(180);
        let stale_agent = AgentRecord {
            agent_id: "db-node-02".into(),
            hostname: "db-core-02.local".into(),
            os_info: "Debian 12".into(),
            ip_addr: "10.0.4.22".into(),
            eps: 42.5,
            last_seen: stale_ts,
            status: "ONLINE".into(),
        };
        upsert_agent(&db, &stale_agent).unwrap();

        let live = record_heartbeat(
            &db,
            "web-node-01",
            Some("web-prod-01.local"),
            Some("Ubuntu 24.04"),
            Some("10.0.4.18"),
            68.2,
            None,
        )
        .unwrap();
        assert_eq!(live.status, "ONLINE");
        assert!((live.eps - 68.2).abs() < f64::EPSILON);

        let agents = list_agents(&db, 60).unwrap();
        assert_eq!(agents.len(), 2);

        let web = agents.iter().find(|a| a.agent_id == "web-node-01").unwrap();
        let db_node = agents.iter().find(|a| a.agent_id == "db-node-02").unwrap();
        assert_eq!(web.status, "ONLINE");
        assert_eq!(db_node.status, "OFFLINE");

        assert!(delete_agent(&db, "db-node-02").unwrap());
        assert!(!delete_agent(&db, "db-node-02").unwrap());
        assert!(get_agent_by_id(&db, "db-node-02").unwrap().is_none());
    }
}
