use crate::error::Result;
use crate::models::AuditEntry;
use crate::storage::Database;
use chrono::{DateTime, Utc};
use rusqlite::params;
use serde_json::Value;

pub fn record_audit(
    db: &Database,
    actor: &str,
    action: &str,
    target_id: &str,
    details: Option<Value>,
) -> Result<()> {
    let conn = db.conn();
    let now = Utc::now().to_rfc3339();
    let details_json = details.map(|v| serde_json::to_string(&v).unwrap_or_default());
    conn.execute(
        "INSERT INTO audit_log (timestamp, actor, action, target_id, details_json) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![now, actor, action, target_id, details_json],
    )?;
    Ok(())
}

pub fn list_audit_entries(db: &Database, limit: usize) -> Result<Vec<AuditEntry>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT id, timestamp, actor, action, target_id, details_json FROM audit_log ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit.clamp(1, 500) as i64], |r| {
        let ts: String = r.get(1)?;
        let details: Option<String> = r.get(5)?;
        Ok(AuditEntry {
            id: r.get(0)?,
            timestamp: DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
            actor: r.get(2)?,
            action: r.get(3)?,
            target_id: r.get(4)?,
            details_json: details.and_then(|s| serde_json::from_str(&s).ok()),
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}
