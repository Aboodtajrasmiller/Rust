use crate::error::Result;
use crate::models::{IncidentCase, IncidentStatus, Severity};
use crate::storage::Database;
use chrono::{DateTime, Utc};
use rusqlite::params;

#[allow(dead_code)]
pub fn next_incident_seq_for_date(db: &Database, date_tag: &str) -> Result<u64> {
    let conn = db.conn();
    let prefix = format!("INC-{}-%", date_tag);
    let mut stmt = conn.prepare("SELECT id FROM incidents WHERE id LIKE ?1")?;
    let rows = stmt.query_map(params![prefix], |r| r.get::<_, String>(0))?;
    let mut max_seq = 0u64;
    for row in rows {
        let id = row?;
        if let Some(tail) = id.rsplit('-').next() {
            if let Ok(n) = tail.parse::<u64>() {
                max_seq = max_seq.max(n);
            }
        }
    }
    Ok(max_seq + 1)
}

pub fn upsert_incident(db: &Database, inc: &IncidentCase) -> Result<()> {
    let conn = db.conn();
    let tactics_json = serde_json::to_string(&inc.tactics)?;
    // Preserve analyst-updated status on conflict (do not overwrite status back to OPEN).
    conn.execute(
        "INSERT INTO incidents (
            id, title, severity, risk_score, status, primary_actor_ip, primary_user,
            tactics_json, alert_count, first_seen, last_seen, summary, updated_at
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
        ON CONFLICT(id) DO UPDATE SET
            severity = excluded.severity,
            risk_score = excluded.risk_score,
            primary_actor_ip = COALESCE(excluded.primary_actor_ip, incidents.primary_actor_ip),
            primary_user = COALESCE(excluded.primary_user, incidents.primary_user),
            tactics_json = excluded.tactics_json,
            alert_count = excluded.alert_count,
            last_seen = excluded.last_seen,
            summary = excluded.summary,
            updated_at = excluded.updated_at",
        params![
            inc.id,
            inc.title,
            inc.severity.to_string(),
            inc.risk_score,
            inc.status.to_string(),
            inc.primary_actor_ip,
            inc.primary_user,
            tactics_json,
            inc.alert_count,
            inc.first_seen.to_rfc3339(),
            inc.last_seen.to_rfc3339(),
            inc.summary,
            inc.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub fn list_incidents(db: &Database) -> Result<Vec<IncidentCase>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT id, title, severity, risk_score, status, primary_actor_ip, primary_user,
                tactics_json, alert_count, first_seen, last_seen, summary, updated_at
         FROM incidents ORDER BY last_seen DESC",
    )?;
    let rows = stmt.query_map([], map_incident_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn get_incident_by_id(db: &Database, id: &str) -> Result<Option<IncidentCase>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT id, title, severity, risk_score, status, primary_actor_ip, primary_user,
                tactics_json, alert_count, first_seen, last_seen, summary, updated_at
         FROM incidents WHERE id = ?1",
    )?;
    let mut rows = stmt.query_map(params![id], map_incident_row)?;
    match rows.next() {
        Some(row) => Ok(Some(row?)),
        None => Ok(None),
    }
}

pub fn update_incident(
    db: &Database,
    id: &str,
    status: Option<IncidentStatus>,
    summary: Option<String>,
) -> Result<bool> {
    let conn = db.conn();
    let exists: bool = conn
        .query_row("SELECT EXISTS(SELECT 1 FROM incidents WHERE id = ?1)", params![id], |r| r.get(0))?;
    if !exists {
        return Ok(false);
    }
    let now = Utc::now().to_rfc3339();
    if let Some(st) = status {
        conn.execute(
            "UPDATE incidents SET status = ?1, updated_at = ?2 WHERE id = ?3",
            params![st.to_string(), now, id],
        )?;
    }
    if let Some(s) = summary {
        conn.execute(
            "UPDATE incidents SET summary = ?1, updated_at = ?2 WHERE id = ?3",
            params![s, now, id],
        )?;
    }
    Ok(true)
}

pub fn count_open_incidents(db: &Database) -> Result<usize> {
    let conn = db.conn();
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM incidents WHERE status != 'CLOSED'",
        [],
        |r| r.get(0),
    )?;
    Ok(count as usize)
}

fn map_incident_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IncidentCase> {
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    let tactics_json: String = r.get(7)?;
    let tactics: Vec<String> = serde_json::from_str(&tactics_json).unwrap_or_default();
    Ok(IncidentCase {
        id: r.get(0)?,
        title: r.get(1)?,
        severity: Severity::from_db_str(&r.get::<_, String>(2)?),
        risk_score: r.get(3)?,
        status: IncidentStatus::from_db_str(&r.get::<_, String>(4)?),
        primary_actor_ip: r.get(5)?,
        primary_user: r.get(6)?,
        tactics,
        alert_count: r.get(8)?,
        first_seen: parse_ts(r.get(9)?),
        last_seen: parse_ts(r.get(10)?),
        summary: r.get(11)?,
        updated_at: parse_ts(r.get(12)?),
    })
}
