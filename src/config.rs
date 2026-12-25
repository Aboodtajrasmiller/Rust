use crate::error::{Result, SentinelError};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AppConfig {
    pub general: GeneralConfig,
    pub storage: StorageConfig,
    pub collectors: CollectorsConfig,
    pub engine: EngineConfig,
    pub api: ApiConfig,
    pub alerts: AlertsConfig,
    #[serde(default)]
    pub playbooks: PlaybooksConfig,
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

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PlaybooksConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub dry_run: bool,
    #[serde(default = "default_playbooks_file")]
    pub playbooks_file: String,
}

impl Default for PlaybooksConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dry_run: true,
            playbooks_file: default_playbooks_file(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_playbooks_file() -> String {
    "./playbooks/default_playbooks.json".to_string()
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
            return Err(SentinelError::Config(
                "general.channel_capacity must be > 0".into(),
            ));
        }
        if self.storage.batch_insert_size == 0 {
            return Err(SentinelError::Config(
                "storage.batch_insert_size must be > 0".into(),
            ));
        }
        if self.engine.max_tracked_windows == 0 {
            return Err(SentinelError::Config(
                "engine.max_tracked_windows must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Returns `true` when `bind_addr` targets a loopback host (`127.0.0.1`, `::1`, `localhost`,
/// or any loopback `IpAddr`).
pub fn is_loopback_bind_addr(bind_addr: &str) -> bool {
    let trimmed = bind_addr.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.ip().is_loopback();
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }

    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inside, _)) => inside,
            None => return false,
        }
    } else if let Some((h, _port)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            trimmed
        } else {
            h
        }
    } else {
        trimmed
    };

    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Fails fast if the API server is configured to bind on a non-loopback address without an
/// API token, unless `allow_insecure_bind` (`--allow-insecure-bind`) is explicitly enabled.
pub fn validate_api_bind_security(
    bind_addr: &str,
    api_token: &str,
    allow_insecure_bind: bool,
) -> Result<()> {
    if is_loopback_bind_addr(bind_addr) || !api_token.trim().is_empty() || allow_insecure_bind {
        return Ok(());
    }
    Err(SentinelError::Config(format!(
        "Refusing to bind API server on non-loopback address '{}' without an API token. \
         Configure api.api_token, set SENTINEL_API_TOKEN, or pass --allow-insecure-bind to \
         explicitly allow unauthenticated remote access.",
        bind_addr
    )))
}

#[cfg(test)]
mod tests {
    use super::{is_loopback_bind_addr, validate_api_bind_security};

    #[test]
    fn detects_loopback_and_non_loopback_bind_addresses() {
        assert!(is_loopback_bind_addr("127.0.0.1:8080"));
        assert!(is_loopback_bind_addr("127.0.0.1"));
        assert!(is_loopback_bind_addr("[::1]:8080"));
        assert!(is_loopback_bind_addr("::1"));
        assert!(is_loopback_bind_addr("localhost:8080"));
        assert!(is_loopback_bind_addr("LOCALHOST:9090"));
        assert!(is_loopback_bind_addr("localhost"));

        assert!(!is_loopback_bind_addr("0.0.0.0:8080"));
        assert!(!is_loopback_bind_addr("[::]:8080"));
        assert!(!is_loopback_bind_addr("192.168.1.25:8080"));
        assert!(!is_loopback_bind_addr("10.0.4.11:8080"));
        assert!(!is_loopback_bind_addr("soc.example.local:8080"));
        assert!(!is_loopback_bind_addr(""));
        assert!(!is_loopback_bind_addr("   "));
    }

    #[test]
    fn loopback_bind_allows_empty_token() {
        assert!(validate_api_bind_security("127.0.0.1:8080", "", false).is_ok());
        assert!(validate_api_bind_security("[::1]:8080", "   ", false).is_ok());
        assert!(validate_api_bind_security("localhost:8080", "", false).is_ok());
    }

    #[test]
    fn non_loopback_bind_requires_token_or_explicit_override() {
        let err = validate_api_bind_security("0.0.0.0:8080", "", false).unwrap_err();
        assert!(err.to_string().contains("--allow-insecure-bind"));
        assert!(validate_api_bind_security("192.168.1.50:8080", "   ", false).is_err());
        assert!(validate_api_bind_security("[::]:8080", "", false).is_err());

        assert!(validate_api_bind_security("0.0.0.0:8080", "secret-token", false).is_ok());
        assert!(validate_api_bind_security("0.0.0.0:8080", "", true).is_ok());
    }
}
