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
use crate::collector::syslog::{run_syslog_tcp, run_syslog_udp};
use crate::collector::{CollectorMetrics, CollectorRegistry};
use crate::config::AppConfig;
use crate::engine::rule_loader::load_rules_dir;
use crate::engine::DetectionEngine;
use crate::intel::IocStore;
use crate::models::{CanonicalEvent, WsEnvelope};
use crate::reporter::jsonl::append_jsonl_alert;
use crate::storage::{alerts_repo, events_repo, incidents_repo, rules_repo, Database};
use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{broadcast, mpsc, watch, RwLock};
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
    no_journald: bool,
    #[arg(long)]
    enable_syslog: bool,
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
    let mut cfg = AppConfig::load_from_file(&cli.config)?;

    if let Ok(env_token) = std::env::var("SENTINEL_API_TOKEN") {
        if !env_token.trim().is_empty() {
            cfg.api.api_token = env_token.trim().to_string();
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(&cfg.general.log_level)),
        )
        .init();

    let rules = load_rules_dir(&cfg.engine.rules_dir)?;
    if cli.validate_rules {
        info!(count = rules.len(), "All rules validated successfully");
        return Ok(());
    }

    let intel = IocStore::load(&cfg.engine.intel_file, &cfg.engine.allowlist_file)?;
    let db = Database::open(&cfg.storage.db_path)?;
    for rule in &rules {
        if let Err(e) = rules_repo::upsert_rule(&db, &rule.def, false) {
            error!(rule_id = %rule.def.id, error = %e, "Failed to persist rule definition");
        }
    }

    let rules_arc = Arc::new(RwLock::new(rules));
    let intel_arc = Arc::new(RwLock::new(intel));
    let metrics = Arc::new(CollectorMetrics::default());
    let collectors = CollectorRegistry::default();
    let checkpoints = CheckpointStore::load(PathBuf::from(&cfg.storage.checkpoint_file));

    let (raw_tx, mut raw_rx) = mpsc::channel(cfg.general.channel_capacity);
    let (ws_tx, _) = broadcast::channel::<WsEnvelope>(512);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let start_time = Instant::now();

    let want_journald = !cli.no_journald
        && (cfg.collectors.enable_journald || cli.log_files.iter().any(|f| f == "journald"));
    if want_journald {
        let tx = raw_tx.clone();
        let m = metrics.clone();
        let backfill = if cli.from_start {
            cfg.collectors.journald_backfill_lines
        } else {
            0
        };
        collectors
            .set_status("journald", "ACTIVE", Some("Streaming systemd-journald".into()))
            .await;
        tokio::spawn(run_journald_collector(tx, m, backfill));
    } else if cli.no_journald {
        collectors
            .set_status("journald", "DISABLED", Some("Disabled via --no-journald".into()))
            .await;
    }

    let mut files = cfg.collectors.watch_files.clone();
    for f in cli.log_files.iter().filter(|f| *f != "journald") {
        files.push(f.clone());
    }
    for f in files {
        tokio::spawn(run_file_tailer(
            PathBuf::from(f),
            cli.from_start,
            raw_tx.clone(),
            metrics.clone(),
            checkpoints.clone(),
        ));
    }

    if cfg.collectors.enable_syslog || cli.enable_syslog {
        tokio::spawn(run_syslog_udp(
            cfg.collectors.syslog_udp_bind.clone(),
            raw_tx.clone(),
            metrics.clone(),
            collectors.clone(),
            shutdown_rx.clone(),
        ));
        tokio::spawn(run_syslog_tcp(
            cfg.collectors.syslog_tcp_bind.clone(),
            raw_tx.clone(),
            metrics.clone(),
            collectors.clone(),
            shutdown_rx.clone(),
        ));
    }

    if cli.simulate {
        let tx = raw_tx.clone();
        let m = metrics.clone();
        let ms = cli.simulate_interval_ms;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            run_attack_simulation(tx, m, ms).await;
        });
    }

    if cfg.api.enabled {
        let bind_addr = cli.bind.unwrap_or_else(|| cfg.api.bind_addr.clone());
        let app_state = AppState {
            db: db.clone(),
            rules: rules_arc.clone(),
            ws_tx: ws_tx.clone(),
            raw_tx: raw_tx.clone(),
            metrics: metrics.clone(),
            collectors: collectors.clone(),
            start_time,
            rules_dir: cfg.engine.rules_dir.clone(),
            api_token: cfg.api.api_token.clone(),
            cors_allowed_origins: cfg.api.cors_allowed_origins.clone(),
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
                let _ = ws_tx.send(WsEnvelope::Telemetry {
                    eps,
                    total_events: ingested,
                    dropped,
                });
            }
        });
    }

    let mut engine = DetectionEngine::new(rules_arc, intel_arc, &cfg.engine);
    let mut gc_timer = interval(Duration::from_secs(cfg.engine.window_gc_interval_secs));
    let mut flush_timer = interval(Duration::from_millis(cfg.storage.batch_flush_ms.max(50)));
    let batch_size = cfg.storage.batch_insert_size.max(1);
    let mut event_batch: Vec<CanonicalEvent> = Vec::with_capacity(batch_size);
    let jsonl_path = cfg.alerts.jsonl_output.clone();
    let default_host = cfg.general.node_name.clone();

    info!("Rust Sentinel Enterprise v2.1.0 pipeline active. Press Ctrl+C to stop.");
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Shutdown signal received; flushing pending events and checkpoints...");
                let _ = shutdown_tx.send(true);
                if !event_batch.is_empty() {
                    if let Err(e) = events_repo::insert_events_batch(&db, &event_batch) {
                        error!(error = %e, "Failed to flush final event batch");
                    }
                    event_batch.clear();
                }
                let _ = checkpoints.persist().await;
                break;
            }
            _ = flush_timer.tick() => {
                if !event_batch.is_empty() {
                    if let Err(e) = events_repo::insert_events_batch(&db, &event_batch) {
                        error!(error = %e, "Failed to flush event batch");
                    }
                    event_batch.clear();
                }
            }
            _ = gc_timer.tick() => {
                engine.run_gc();
                if let Err(e) = events_repo::purge_old_events(&db, cfg.storage.retention_days_events) {
                    error!(error = %e, "Failed to purge old events");
                }
                let _ = checkpoints.persist().await;
            }
            Some(raw) = raw_rx.recv() => {
                let event = parser::parse_event(raw, &default_host);
                event_batch.push(event.clone());
                if event_batch.len() >= batch_size {
                    if let Err(e) = events_repo::insert_events_batch(&db, &event_batch) {
                        error!(error = %e, "Failed to persist event batch");
                    }
                    event_batch.clear();
                }
                let (alerts, incidents) = engine.process_event(&event).await;
                for inc in incidents {
                    if let Err(e) = incidents_repo::upsert_incident(&db, &inc) {
                        error!(error = %e, "Failed to upsert incident");
                    }
                    let _ = ws_tx.send(WsEnvelope::IncidentUpdated(inc));
                }
                for mut alert in alerts {
                    if let Err(e) = rules_repo::record_rule_hit(&db, &alert.rule_id) {
                        error!(rule_id = %alert.rule_id, error = %e, "Failed to update rule hit count");
                    }
                    if let Err(e) = alerts_repo::insert_alert(&db, &mut alert) {
                        error!(error = %e, "Failed to persist alert");
                    }
                    if let Err(e) = append_jsonl_alert(&jsonl_path, &alert) {
                        error!(error = %e, "Failed to append JSONL alert");
                    }
                    let _ = ws_tx.send(WsEnvelope::Alert(alert));
                }
            }
        }
    }
    Ok(())
}
