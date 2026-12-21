use crate::error::Result;
use crate::models::RuleDefinition;
use crate::storage::Database;
use chrono::Utc;
use rusqlite::params;

#[allow(dead_code)]
pub fn upsert_rule(db: &Database, def: &RuleDefinition, is_custom: bool) -> Result<()> {
    let conn = db.conn();
    let now = Utc::now().to_rfc3339();
    let def_json = serde_json::to_string(def)?;
    conn.execute(
        "INSERT INTO rules (id, enabled, definition_json, is_custom, hit_count, updated_at)
         VALUES (?1, ?2, ?3, ?4, 0, ?5)
         ON CONFLICT(id) DO UPDATE SET
             enabled = excluded.enabled,
             definition_json = excluded.definition_json,
             updated_at = excluded.updated_at",
        params![def.id, def.enabled as i32, def_json, is_custom as i32, now],
    )?;
    Ok(())
}

#[allow(dead_code)]
pub fn record_rule_hit(db: &Database, rule_id: &str) -> Result<()> {
    let conn = db.conn();
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE rules SET hit_count = hit_count + 1, last_triggered_at = ?1, updated_at = ?1 WHERE id = ?2",
        params![now, rule_id],
    )?;
    Ok(())
}

#[allow(dead_code)]
pub fn list_persisted_rules(db: &Database) -> Result<Vec<(RuleDefinition, u64, Option<String>)>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT definition_json, hit_count, last_triggered_at FROM rules ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        let json: String = r.get(0)?;
        let hits: i64 = r.get(1)?;
        let last: Option<String> = r.get(2)?;
        Ok((json, hits.max(0) as u64, last))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (json, hits, last) = row?;
        if let Ok(def) = serde_json::from_str::<RuleDefinition>(&json) {
            out.push((def, hits, last));
        }
    }
    Ok(out)
}

pub fn list_custom_rules(db: &Database) -> Result<Vec<RuleDefinition>> {
    let conn = db.conn();
    let mut stmt = conn.prepare(
        "SELECT definition_json FROM rules WHERE is_custom = 1 ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut out = Vec::new();
    for row in rows {
        if let Ok(def) = serde_json::from_str::<RuleDefinition>(&row?) {
            out.push(def);
        }
    }
    Ok(out)
}
