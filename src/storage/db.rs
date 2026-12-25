use crate::error::Result;
use chrono::Utc;
use rusqlite::{params, Connection};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use tracing::info;

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open<P: AsRef<Path>>(db_path: P) -> Result<Self> {
        if let Some(parent) = db_path.as_ref().parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path.as_ref())?;
        Self::apply_migrations(&conn)?;
        info!(path = %db_path.as_ref().display(), "SQLite WAL database initialized");
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    #[allow(dead_code)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::apply_migrations(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().expect("sqlite mutex poisoned")
    }

    fn apply_migrations(conn: &Connection) -> Result<()> {
        conn.execute_batch(include_str!("../../migrations/001_init.sql"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );",
        )?;

        let v2_applied: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = 2)",
            [],
            |r| r.get(0),
        )?;

        if !v2_applied {
            let has_agent_col = Self::table_has_column(conn, "events", "agent_id")?;
            let migration_sql = include_str!("../../migrations/002_agents_and_playbooks.sql");
            if has_agent_col {
                let filtered: String = migration_sql
                    .lines()
                    .filter(|line| {
                        !line
                            .trim_start()
                            .to_ascii_uppercase()
                            .starts_with("ALTER TABLE EVENTS ADD COLUMN AGENT_ID")
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                conn.execute_batch(&filtered)?;
            } else {
                conn.execute_batch(migration_sql)?;
            }
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (2, ?1)",
                params![Utc::now().to_rfc3339()],
            )?;
        }

        Ok(())
    }

    fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
        let sql = format!("PRAGMA table_info({})", table);
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            if name.eq_ignore_ascii_case(column) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
