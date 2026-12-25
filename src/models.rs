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

    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" => Severity::Critical,
            "HIGH" => Severity::High,
            "MEDIUM" => Severity::Medium,
            _ => Severity::Low,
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

impl SourceType {
    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "JOURNALD" => SourceType::Journald,
            "FILE_TAIL" | "FILETAIL" => SourceType::FileTail,
            "SYSLOG" => SourceType::Syslog,
            "SIMULATOR" => SourceType::Simulator,
            _ => SourceType::Api,
        }
    }
}

impl fmt::Display for SourceType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            SourceType::Journald => "JOURNALD",
            SourceType::FileTail => "FILE_TAIL",
            SourceType::Syslog => "SYSLOG",
            SourceType::Simulator => "SIMULATOR",
            SourceType::Api => "API",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Success,
    Failure,
    Unknown,
}

impl Outcome {
    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "SUCCESS" => Outcome::Success,
            "FAILURE" => Outcome::Failure,
            _ => Outcome::Unknown,
        }
    }
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Outcome::Success => "SUCCESS",
            Outcome::Failure => "FAILURE",
            Outcome::Unknown => "UNKNOWN",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AlertStatus {
    New,
    InProgress,
    Resolved,
    FalsePositive,
}

impl AlertStatus {
    #[allow(dead_code)]
    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "IN_PROGRESS" => AlertStatus::InProgress,
            "RESOLVED" => AlertStatus::Resolved,
            "FALSE_POSITIVE" => AlertStatus::FalsePositive,
            _ => AlertStatus::New,
        }
    }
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

impl IncidentStatus {
    pub fn from_db_str(s: &str) -> Self {
        match s.trim().to_ascii_uppercase().as_str() {
            "INVESTIGATING" => IncidentStatus::Investigating,
            "CONTAINED" => IncidentStatus::Contained,
            "CLOSED" => IncidentStatus::Closed,
            _ => IncidentStatus::Open,
        }
    }
}

impl fmt::Display for IncidentStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            IncidentStatus::Open => "OPEN",
            IncidentStatus::Investigating => "INVESTIGATING",
            IncidentStatus::Contained => "CONTAINED",
            IncidentStatus::Closed => "CLOSED",
        };
        write!(f, "{}", s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub target_id: String,
    pub details_json: Option<serde_json::Value>,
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
    #[serde(default)]
    pub agent_id: Option<String>,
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
            agent_id: None,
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
    Alert(Box<SecurityAlert>),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub hostname: String,
    pub os_info: String,
    pub ip_addr: String,
    pub eps: f64,
    pub last_seen: DateTime<Utc>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBatchPayload {
    pub agent_id: String,
    pub hostname: String,
    pub os_info: String,
    #[serde(default)]
    pub ip_addr: Option<String>,
    #[serde(default)]
    pub eps: Option<f64>,
    pub events: Vec<CanonicalEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHeartbeatPayload {
    pub agent_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub os_info: Option<String>,
    #[serde(default)]
    pub ip_addr: Option<String>,
    #[serde(default)]
    pub eps: f64,
    #[serde(default)]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantinedIp {
    pub ip: String,
    pub reason: String,
    pub added_by: String,
    pub created_at: DateTime<Utc>,
}
