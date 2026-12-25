pub mod rest;
pub mod server;
pub mod ws;

use crate::collector::{CollectorMetrics, CollectorRegistry};
use crate::engine::rule_loader::CompiledRule;
use crate::models::{CanonicalEvent, RawEvent, WsEnvelope};
use crate::reporter::playbooks::PlaybookEngine;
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
    pub canonical_tx: mpsc::Sender<CanonicalEvent>,
    pub metrics: Arc<CollectorMetrics>,
    pub collectors: CollectorRegistry,
    pub playbooks: PlaybookEngine,
    pub start_time: Instant,
    pub rules_dir: String,
    #[allow(dead_code)]
    pub api_token: String,
    pub cors_allowed_origins: Vec<String>,
}
