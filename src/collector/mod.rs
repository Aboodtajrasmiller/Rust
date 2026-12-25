pub mod agent_shipper;
pub mod file_tailer;
pub mod journald;
pub mod simulator;
pub mod syslog;

use crate::models::RawEvent;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::Sender;
use tokio::sync::RwLock;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorStatusEntry {
    pub name: String,
    pub state: String,
    pub message: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Default, Clone)]
pub struct CollectorRegistry {
    inner: Arc<RwLock<HashMap<String, CollectorStatusEntry>>>,
}

impl CollectorRegistry {
    pub async fn set_status(&self, name: &str, state: &str, message: Option<String>) {
        self.inner.write().await.insert(
            name.to_string(),
            CollectorStatusEntry {
                name: name.to_string(),
                state: state.to_string(),
                message,
                updated_at: Utc::now(),
            },
        );
    }

    #[allow(dead_code)]
    pub async fn snapshot(&self) -> Vec<CollectorStatusEntry> {
        let mut out: Vec<_> = self.inner.read().await.values().cloned().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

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
