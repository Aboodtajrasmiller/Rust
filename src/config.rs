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
