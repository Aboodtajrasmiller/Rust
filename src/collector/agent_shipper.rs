use crate::collector::file_tailer::CheckpointStore;
use crate::collector::CollectorMetrics;
use crate::models::{AgentBatchPayload, AgentHeartbeatPayload, CanonicalEvent, RawEvent};
use crate::parser;
use reqwest::StatusCode;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{mpsc, watch};
use tokio::time::{interval, sleep, Duration};
use tracing::{error, info, warn};

const MAX_SHIP_ATTEMPTS: u32 = 5;
const INITIAL_BACKOFF_MS: u64 = 500;
const MAX_BACKOFF_MS: u64 = 15_000;
const HEARTBEAT_INTERVAL_SECS: u64 = 15;

#[derive(Debug, Clone)]
pub struct AgentShipperConfig {
    pub server_url: String,
    pub agent_id: String,
    pub hostname: String,
    pub os_info: String,
    pub ip_addr: String,
    pub api_token: String,
    pub batch_size: usize,
    pub batch_flush_ms: u64,
}

#[derive(Clone)]
pub struct AgentShipper {
    client: reqwest::Client,
    cfg: AgentShipperConfig,
}

pub fn normalize_server_url(raw: &str) -> String {
    raw.trim().trim_end_matches('/').to_string()
}

pub fn backoff_delay_ms(attempt: u32) -> u64 {
    let shift = attempt.min(10);
    INITIAL_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_BACKOFF_MS)
}

pub fn detect_os_info() -> String {
    format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH)
}

impl AgentShipper {
    pub fn new(mut cfg: AgentShipperConfig) -> anyhow::Result<Self> {
        cfg.server_url = normalize_server_url(&cfg.server_url);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self { client, cfg })
    }

    pub async fn send_batch(&self, events: Vec<CanonicalEvent>, eps: f64) -> anyhow::Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let url = format!("{}/api/v1/ingest/batch", self.cfg.server_url);
        let payload = AgentBatchPayload {
            agent_id: self.cfg.agent_id.clone(),
            hostname: self.cfg.hostname.clone(),
            os_info: self.cfg.os_info.clone(),
            ip_addr: Some(self.cfg.ip_addr.clone()),
            eps: Some(eps),
            events,
        };

        for attempt in 0..MAX_SHIP_ATTEMPTS {
            let mut req = self.client.post(&url).json(&payload);
            if !self.cfg.api_token.trim().is_empty() {
                req = req.bearer_auth(self.cfg.api_token.trim());
            }

            match req.send().await {
                Ok(resp) if resp.status().is_success() => return Ok(()),
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_client_error() && status != StatusCode::TOO_MANY_REQUESTS {
                        let body = resp.text().await.unwrap_or_default();
                        anyhow::bail!(
                            "Central server rejected batch with {} (non-retryable): {}",
                            status,
                            body
                        );
                    }
                    warn!(
                        attempt = attempt + 1,
                        status = %status,
                        "Central server returned retryable error for batch"
                    );
                }
                Err(e) => {
                    warn!(
                        attempt = attempt + 1,
                        error = %e,
                        "Failed to deliver event batch to central server"
                    );
                }
            }

            if attempt + 1 < MAX_SHIP_ATTEMPTS {
                sleep(Duration::from_millis(backoff_delay_ms(attempt))).await;
            }
        }

        anyhow::bail!(
            "Exhausted {} retry attempts shipping batch to {}",
            MAX_SHIP_ATTEMPTS,
            url
        )
    }

    pub async fn send_heartbeat(&self, eps: f64, status: &str) -> anyhow::Result<()> {
        let url = format!("{}/api/v1/agents/heartbeat", self.cfg.server_url);
        let payload = AgentHeartbeatPayload {
            agent_id: self.cfg.agent_id.clone(),
            hostname: Some(self.cfg.hostname.clone()),
            os_info: Some(self.cfg.os_info.clone()),
            ip_addr: Some(self.cfg.ip_addr.clone()),
            eps,
            status: Some(status.to_string()),
        };

        let mut req = self.client.post(&url).json(&payload);
        if !self.cfg.api_token.trim().is_empty() {
            req = req.bearer_auth(self.cfg.api_token.trim());
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status_code = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("Heartbeat rejected with {}: {}", status_code, body);
        }
        Ok(())
    }
}

pub async fn run_agent_loop(
    shipper: AgentShipper,
    mut raw_rx: mpsc::Receiver<RawEvent>,
    metrics: Arc<CollectorMetrics>,
    checkpoints: CheckpointStore,
    shutdown_tx: watch::Sender<bool>,
    start_time: Instant,
) -> anyhow::Result<()> {
    let effective_batch = shipper.cfg.batch_size.max(1);
    let batch_flush_ms = shipper.cfg.batch_flush_ms;
    let mut flush_timer = interval(Duration::from_millis(batch_flush_ms.max(50)));
    let mut hb_timer = interval(Duration::from_secs(HEARTBEAT_INTERVAL_SECS));
    let mut buffer: Vec<CanonicalEvent> = Vec::with_capacity(effective_batch);

    info!(
        agent_id = %shipper.cfg.agent_id,
        server = %shipper.cfg.server_url,
        batch_size = effective_batch,
        flush_ms = batch_flush_ms,
        "Rust Sentinel distributed agent active. Press Ctrl+C to stop."
    );

    if let Err(e) = shipper.send_heartbeat(0.0, "ONLINE").await {
        warn!(error = %e, "Initial agent heartbeat failed; will retry on schedule");
    }

    let current_eps = |m: &CollectorMetrics, started: Instant| -> f64 {
        let (ingested, _) = m.snapshot();
        let uptime = started.elapsed().as_secs_f64().max(1.0);
        ((ingested as f64 / uptime) * 10.0).round() / 10.0
    };

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Agent shutdown signal received; flushing pending batch and checkpoints...");
                let _ = shutdown_tx.send(true);
                let eps = current_eps(&metrics, start_time);
                if !buffer.is_empty() {
                    let pending = std::mem::take(&mut buffer);
                    if let Err(e) = shipper.send_batch(pending, eps).await {
                        error!(error = %e, "Failed to flush final agent event batch");
                    }
                }
                let _ = shipper.send_heartbeat(0.0, "OFFLINE").await;
                let _ = checkpoints.persist().await;
                break;
            }
            _ = flush_timer.tick() => {
                if !buffer.is_empty() {
                    let eps = current_eps(&metrics, start_time);
                    let batch = std::mem::take(&mut buffer);
                    if let Err(e) = shipper.send_batch(batch, eps).await {
                        error!(error = %e, "Agent batch flush failed");
                    }
                    let _ = checkpoints.persist().await;
                }
            }
            _ = hb_timer.tick() => {
                let eps = current_eps(&metrics, start_time);
                if let Err(e) = shipper.send_heartbeat(eps, "ONLINE").await {
                    warn!(error = %e, "Periodic agent heartbeat failed");
                }
            }
            Some(raw) = raw_rx.recv() => {
                let mut event = parser::parse_event(raw, &shipper.cfg.hostname);
                event.agent_id = Some(shipper.cfg.agent_id.clone());
                buffer.push(event);
                if buffer.len() >= effective_batch {
                    let eps = current_eps(&metrics, start_time);
                    let batch = std::mem::take(&mut buffer);
                    if let Err(e) = shipper.send_batch(batch, eps).await {
                        error!(error = %e, "Agent batch shipment failed");
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{backoff_delay_ms, normalize_server_url};

    #[test]
    fn normalizes_server_url_trailing_slashes() {
        assert_eq!(
            normalize_server_url("https://soc.uni.local:8080///"),
            "https://soc.uni.local:8080"
        );
        assert_eq!(
            normalize_server_url("  http://10.0.4.11:8080/ "),
            "http://10.0.4.11:8080"
        );
    }

    #[test]
    fn exponential_backoff_grows_and_caps_at_15s() {
        assert_eq!(backoff_delay_ms(0), 500);
        assert_eq!(backoff_delay_ms(1), 1_000);
        assert_eq!(backoff_delay_ms(2), 2_000);
        assert_eq!(backoff_delay_ms(3), 4_000);
        assert_eq!(backoff_delay_ms(4), 8_000);
        assert_eq!(backoff_delay_ms(5), 15_000);
        assert_eq!(backoff_delay_ms(20), 15_000);
    }
}
