use crate::error::Result;
use crate::models::QuarantinedIp;
use crate::storage::Database;
use chrono::{DateTime, Utc};
use rusqlite::params;

pub fn upsert_quarantine(
    db: &Database,
    ip: &str,
    reason: &str,
    added_by: &str,
) -> Result<QuarantinedIp> {
    let now = Utc::now();
    let entry = QuarantinedIp {
        ip: ip.trim().to_string(),
        reason: reason.trim().to_string(),
        added_by: added_by.trim().to_string(),
        created_at: now,
    };
    let conn = db.conn();
    conn.execute(
        "INSERT INTO quarantined_ips (ip, reason, added_by, created_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(ip) DO UPDATE SET
             reason = excluded.reason,
             added_by = excluded.added_by,
             created_at = excluded.created_at",
        params![
            entry.ip,
            entry.reason,
            entry.added_by,
            entry.created_at.to_rfc3339()
        ],
    )?;
    Ok(entry)
}

pub fn remove_quarantine(db: &Database, ip: &str) -> Result<bool> {
    let conn = db.conn();
    let affected = conn.execute(
        "DELETE FROM quarantined_ips WHERE ip = ?1",
        params![ip.trim()],
    )?;
    Ok(affected > 0)
}

pub fn list_quarantined_ips(db: &Database) -> Result<Vec<QuarantinedIp>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT ip, reason, added_by, created_at
         FROM quarantined_ips
         ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        let ts: String = r.get(3)?;
        let created_at = DateTime::parse_from_rfc3339(&ts)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        Ok(QuarantinedIp {
            ip: r.get(0)?,
            reason: r.get(1)?,
            added_by: r.get(2)?,
            created_at,
        })
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn is_quarantined(db: &Database, ip: &str) -> Result<bool> {
    let conn = db.conn();
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM quarantined_ips WHERE ip = ?1)",
        params![ip.trim()],
        |r| r.get(0),
    )?;
    Ok(exists)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::Database;

    #[test]
    fn quarantine_crud_flow() {
        let db = Database::open_in_memory().unwrap();
        assert!(!is_quarantined(&db, "185.220.101.45").unwrap());

        let q = upsert_quarantine(&db, "185.220.101.45", "Tor exit PrivEsc", "soc-lead").unwrap();
        assert_eq!(q.ip, "185.220.101.45");
        assert!(is_quarantined(&db, "185.220.101.45").unwrap());

        let all = list_quarantined_ips(&db).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].added_by, "soc-lead");

        assert!(remove_quarantine(&db, "185.220.101.45").unwrap());
        assert!(!remove_quarantine(&db, "185.220.101.45").unwrap());
        assert!(!is_quarantined(&db, "185.220.101.45").unwrap());
    }
}
