use crate::error::Result;
use crate::models::{CanonicalEvent, Outcome, SourceType};
use crate::storage::Database;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, params_from_iter, types::Value};

#[derive(Debug, Default, Clone)]
pub struct EventFilter {
    pub limit: usize,
    pub offset: usize,
    pub agent_id: Option<String>,
    pub src_ip: Option<String>,
    pub service: Option<String>,
    pub action: Option<String>,
    pub q: Option<String>,
}

pub fn insert_events_batch(db: &Database, events: &[CanonicalEvent]) -> Result<usize> {
    if events.is_empty() {
        return Ok(0);
    }
    let mut conn = db.conn();
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            "INSERT OR IGNORE INTO events (
                id, timestamp, ingested_at, host, agent_id, source_type, source_name, service,
                src_ip, src_port, dst_ip, dst_port, user, action, outcome,
                http_method, http_path, http_status, http_user_agent, raw_message, raw_sha256
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)",
        )?;
        for ev in events {
            stmt.execute(params![
                ev.event_id,
                ev.timestamp.to_rfc3339(),
                ev.ingested_at.to_rfc3339(),
                ev.host,
                ev.agent_id,
                ev.source_type.to_string(),
                ev.source_name,
                ev.service,
                ev.src_ip,
                ev.src_port,
                ev.dst_ip,
                ev.dst_port,
                ev.user,
                ev.action,
                ev.outcome.map(|o| o.to_string()),
                ev.http_method,
                ev.http_path,
                ev.http_status,
                ev.http_user_agent,
                ev.raw_message,
                ev.raw_sha256,
            ])?;
        }
    }
    tx.commit()?;
    Ok(events.len())
}

#[allow(dead_code)]
pub fn insert_event(db: &Database, ev: &CanonicalEvent) -> Result<()> {
    insert_events_batch(db, std::slice::from_ref(ev))?;
    Ok(())
}

pub fn count_events(db: &Database) -> Result<u64> {
    let conn = db.conn();
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    Ok(count as u64)
}

pub fn get_event_by_id(db: &Database, event_id: &str) -> Result<Option<CanonicalEvent>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, ingested_at, host, agent_id, source_type, source_name, service,
                src_ip, src_port, dst_ip, dst_port, user, action, outcome,
                http_method, http_path, http_status, http_user_agent, raw_message, raw_sha256
         FROM events WHERE id = ?1",
    )?;
    let mut rows = stmt.query_map(params![event_id], map_event_row)?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}

pub fn search_events(db: &Database, filter: &EventFilter) -> Result<Vec<CanonicalEvent>> {
    let conn = db.conn();
    let mut sql = String::from(
        "SELECT id, timestamp, ingested_at, host, agent_id, source_type, source_name, service,
                src_ip, src_port, dst_ip, dst_port, user, action, outcome,
                http_method, http_path, http_status, http_user_agent, raw_message, raw_sha256
         FROM events WHERE 1=1",
    );
    let mut bind: Vec<Value> = Vec::new();
    if let Some(ref agent) = filter.agent_id {
        if !agent.trim().is_empty() {
            sql.push_str(" AND agent_id = ?");
            bind.push(Value::Text(agent.trim().to_string()));
        }
    }
    if let Some(ref ip) = filter.src_ip {
        if !ip.trim().is_empty() {
            sql.push_str(" AND src_ip = ?");
            bind.push(Value::Text(ip.trim().to_string()));
        }
    }
    if let Some(ref svc) = filter.service {
        if !svc.trim().is_empty() {
            sql.push_str(" AND LOWER(service) = LOWER(?)");
            bind.push(Value::Text(svc.trim().to_string()));
        }
    }
    if let Some(ref act) = filter.action {
        if !act.trim().is_empty() {
            sql.push_str(" AND LOWER(action) = LOWER(?)");
            bind.push(Value::Text(act.trim().to_string()));
        }
    }
    if let Some(ref q) = filter.q {
        let qt = q.trim();
        if !qt.is_empty() {
            let pattern = format!("%{}%", qt.to_lowercase());
            sql.push_str(
                " AND (LOWER(raw_message) LIKE ? OR LOWER(COALESCE(src_ip,'')) LIKE ? OR LOWER(COALESCE(user,'')) LIKE ? OR LOWER(COALESCE(service,'')) LIKE ? OR LOWER(COALESCE(http_path,'')) LIKE ? OR LOWER(COALESCE(agent_id,'')) LIKE ?)",
            );
            for _ in 0..6 {
                bind.push(Value::Text(pattern.clone()));
            }
        }
    }
    let limit = filter.limit.clamp(1, 500) as i64;
    let offset = filter.offset as i64;
    sql.push_str(" ORDER BY timestamp DESC LIMIT ? OFFSET ?");
    bind.push(Value::Integer(limit));
    bind.push(Value::Integer(offset));

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(bind), map_event_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn purge_old_events(db: &Database, retention_days: u64) -> Result<usize> {
    if retention_days == 0 {
        return Ok(0);
    }
    let cutoff = (Utc::now() - Duration::days(retention_days as i64)).to_rfc3339();
    let conn = db.conn();
    let deleted = conn.execute("DELETE FROM events WHERE timestamp < ?1", params![cutoff])?;
    Ok(deleted)
}

fn map_event_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CanonicalEvent> {
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    let source_type_str: String = r.get(5)?;
    let outcome_opt: Option<String> = r.get(14)?;
    Ok(CanonicalEvent {
        event_id: r.get(0)?,
        timestamp: parse_ts(r.get(1)?),
        ingested_at: parse_ts(r.get(2)?),
        host: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        agent_id: r.get(4)?,
        source_type: SourceType::from_db_str(&source_type_str),
        source_name: r.get(6)?,
        service: r.get(7)?,
        pid: None,
        src_ip: r.get(8)?,
        src_port: r.get::<_, Option<i64>>(9)?.and_then(|n| u16::try_from(n).ok()),
        dst_ip: r.get(10)?,
        dst_port: r.get::<_, Option<i64>>(11)?.and_then(|n| u16::try_from(n).ok()),
        user: r.get(12)?,
        action: r.get(13)?,
        outcome: outcome_opt.map(|s| Outcome::from_db_str(&s)),
        http_method: r.get(15)?,
        http_path: r.get(16)?,
        http_status: r.get::<_, Option<i64>>(17)?.and_then(|n| u16::try_from(n).ok()),
        http_user_agent: r.get(18)?,
        raw_message: r.get(19)?,
        raw_sha256: r.get(20)?,
        tags: Vec::new(),
    })
}
