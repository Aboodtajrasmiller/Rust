use crate::error::Result;
use crate::models::{AlertStatus, SecurityAlert, Severity};
use crate::storage::Database;
use chrono::{DateTime, Utc};
use rusqlite::params;

pub fn insert_alert(db: &Database, alert: &mut SecurityAlert) -> Result<i64> {
    let conn = db.conn();
    conn.execute(
        "INSERT INTO alerts (uuid, event_id, timestamp, rule_id, rule_name, severity, base_severity, risk_score, mitre_tactic, mitre_id, src_ip, ip_scope, ioc_label, user, source_name, hit_count, incident_id, status, assignee, analyst_notes, raw_log, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
        params![
            alert.uuid, alert.event_id, alert.timestamp.to_rfc3339(), alert.rule_id, alert.rule_name,
            alert.severity.to_string(), alert.base_severity.to_string(), alert.risk_score,
            alert.mitre_tactic, alert.mitre_id, alert.src_ip, alert.ip_scope, alert.ioc_label,
            alert.user, alert.source_name, alert.hit_count, alert.incident_id, alert.status.to_string(),
            alert.assignee, alert.analyst_notes, alert.raw_log, alert.updated_at.to_rfc3339(),
        ],
    )?;
    let id = conn.last_insert_rowid();
    alert.id = Some(id);
    Ok(id)
}

pub fn list_recent_alerts(db: &Database, limit: usize) -> Result<Vec<SecurityAlert>> {
    let conn = db.conn();
    let mut stmt = conn.prepare("SELECT id, uuid, event_id, timestamp, rule_id, rule_name, severity, base_severity, risk_score, mitre_tactic, mitre_id, src_ip, ip_scope, ioc_label, user, source_name, hit_count, incident_id, status, assignee, analyst_notes, raw_log, updated_at FROM alerts ORDER BY id DESC LIMIT ?1")?;
    let rows = stmt.query_map(params![limit as i64], map_alert_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn list_alerts_for_incident(db: &Database, incident_id: &str) -> Result<Vec<SecurityAlert>> {
    let conn = db.conn();
    let mut stmt = conn.prepare("SELECT id, uuid, event_id, timestamp, rule_id, rule_name, severity, base_severity, risk_score, mitre_tactic, mitre_id, src_ip, ip_scope, ioc_label, user, source_name, hit_count, incident_id, status, assignee, analyst_notes, raw_log, updated_at FROM alerts WHERE incident_id = ?1 ORDER BY timestamp ASC, id ASC")?;
    let rows = stmt.query_map(params![incident_id], map_alert_row)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn map_alert_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SecurityAlert> {
    let parse_ts = |s: String| {
        DateTime::parse_from_rfc3339(&s)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now())
    };
    let parse_sev = |s: String| match s.as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        _ => Severity::Low,
    };
    let parse_status = |s: String| match s.as_str() {
        "IN_PROGRESS" => AlertStatus::InProgress,
        "RESOLVED" => AlertStatus::Resolved,
        "FALSE_POSITIVE" => AlertStatus::FalsePositive,
        _ => AlertStatus::New,
    };
    Ok(SecurityAlert {
        id: Some(r.get(0)?),
        uuid: r.get(1)?,
        event_id: r.get(2)?,
        timestamp: parse_ts(r.get(3)?),
        rule_id: r.get(4)?,
        rule_name: r.get(5)?,
        severity: parse_sev(r.get(6)?),
        base_severity: parse_sev(r.get(7)?),
        risk_score: r.get(8)?,
        mitre_tactic: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
        mitre_id: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
        src_ip: r.get(11)?,
        ip_scope: r.get(12)?,
        ioc_label: r.get(13)?,
        user: r.get(14)?,
        source_name: r.get::<_, Option<String>>(15)?.unwrap_or_default(),
        hit_count: r.get(16)?,
        incident_id: r.get(17)?,
        status: parse_status(r.get(18)?),
        assignee: r.get(19)?,
        analyst_notes: r.get(20)?,
        raw_log: r.get(21)?,
        updated_at: parse_ts(r.get(22)?),
    })
}

pub fn update_alert_triage(db: &Database, id: i64, status: Option<AlertStatus>, assignee: Option<String>, notes: Option<String>) -> Result<bool> {
    let conn = db.conn();
    let now = Utc::now().to_rfc3339();
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM alerts WHERE id = ?1)",
        params![id],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(false);
    }
    if let Some(st) = status {
        conn.execute("UPDATE alerts SET status = ?1, updated_at = ?2 WHERE id = ?3", params![st.to_string(), now, id])?;
    }
    if let Some(a) = assignee {
        conn.execute("UPDATE alerts SET assignee = ?1, updated_at = ?2 WHERE id = ?3", params![a, now, id])?;
    }
    if let Some(n) = notes {
        conn.execute("UPDATE alerts SET analyst_notes = ?1, updated_at = ?2 WHERE id = ?3", params![n, now, id])?;
    }
    Ok(true)
}
