use clap::Parser;
use rust_sentinel_enterprise::api::AppState;
use rust_sentinel_enterprise::collector::agent_shipper::{
    detect_os_info, run_agent_loop, AgentShipper, AgentShipperConfig,
};
use rust_sentinel_enterprise::collector::file_tailer::{run_file_tailer, CheckpointStore};
use rust_sentinel_enterprise::collector::journald::run_journald_collector;
use rust_sentinel_enterprise::collector::simulator::{
    run_attack_simulation, run_distributed_attack_simulation,
};
use rust_sentinel_enterprise::collector::syslog::{run_syslog_tcp, run_syslog_udp};
use rust_sentinel_enterprise::collector::{CollectorMetrics, CollectorRegistry};
use rust_sentinel_enterprise::config::{
    is_loopback_bind_addr, validate_api_bind_security, AppConfig,
};
use rust_sentinel_enterprise::engine::rule_loader::{load_rules_dir, CompiledRule};
use rust_sentinel_enterprise::engine::DetectionEngine;
use rust_sentinel_enterprise::intel::IocStore;
use rust_sentinel_enterprise::models::{CanonicalEvent, RawEvent, WsEnvelope};
use rust_sentinel_enterprise::reporter::jsonl::append_jsonl_alert;
use rust_sentinel_enterprise::reporter::playbooks::PlaybookEngine;
use rust_sentinel_enterprise::reporter::webhook::WebhookDispatcher;
use rust_sentinel_enterprise::storage::{
    agents_repo, alerts_repo, events_repo, incidents_repo, rules_repo, Database,
};
use rust_sentinel_enterprise::{api, parser, ui};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::{broadcast, mpsc, watch, RwLock};
use tokio::time::{interval, Duration};
use tracing::{error, info, warn};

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
    allow_insecure_bind: bool,
    #[arg(long)]
    agent_mode: bool,
    #[arg(long)]
    server_url: Option<String>,
    #[arg(long)]
    agent_id: Option<String>,
    #[arg(long)]
    tui: bool,
    #[arg(long)]
    validate_rules: bool,
}

async fn spawn_collectors(
    cli: &Cli,
    cfg: &AppConfig,
    raw_tx: &mpsc::Sender<RawEvent>,
    metrics: &Arc<CollectorMetrics>,
    collectors: &CollectorRegistry,
    checkpoints: &CheckpointStore,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let want_journald = !cli.no_journald
        && (cfg.collectors.enable_journald || cli.log_files.iter().any(|f| f == "journald"));
    if want_journald {
        let tx = raw_tx.clone();
        let m = metrics.clone();
        let col = collectors.clone();
        let backfill = if cli.from_start {
            cfg.collectors.journald_backfill_lines
        } else {
            0
        };
        collectors
            .set_status("journald", "ACTIVE", Some("Starting systemd-journald".into()))
            .await;
        tokio::spawn(run_journald_collector(tx, m, col, backfill));
    } else if cli.no_journald {
        collectors
            .set_status(
                "journald",
                "DISABLED",
                Some("Disabled via --no-journald".into()),
            )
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

    if cli.simulate && cli.agent_mode {
        let tx = raw_tx.clone();
        let m = metrics.clone();
        let ms = cli.simulate_interval_ms;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            run_attack_simulation(tx, m, ms).await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_canonical_event(
    event: CanonicalEvent,
    event_batch: &mut Vec<CanonicalEvent>,
    batch_size: usize,
    db: &Database,
    engine: &mut DetectionEngine,
    ws_tx: &broadcast::Sender<WsEnvelope>,
    jsonl_path: &str,
    webhook: Option<&WebhookDispatcher>,
    playbooks: &PlaybookEngine,
) {
    event_batch.push(event.clone());
    if event_batch.len() >= batch_size {
        if let Err(e) = events_repo::insert_events_batch(db, event_batch) {
            error!(error = %e, "Failed to persist event batch");
        }
        event_batch.clear();
    }

    let (alerts, incidents) = engine.process_event(&event).await;
    if !alerts.is_empty() && !event_batch.is_empty() {
        if let Err(e) = events_repo::insert_events_batch(db, event_batch) {
            error!(error = %e, "Failed to flush event batch before alert insert");
        }
        event_batch.clear();
    }

    for inc in incidents {
        if let Err(e) = incidents_repo::upsert_incident(db, &inc) {
            error!(error = %e, "Failed to upsert incident");
        }
        let _ = ws_tx.send(WsEnvelope::IncidentUpdated(inc));
    }

    for mut alert in alerts {
        if let Err(e) = rules_repo::record_rule_hit(db, &alert.rule_id) {
            error!(rule_id = %alert.rule_id, error = %e, "Failed to update rule hit count");
        }
        if let Err(e) = alerts_repo::insert_alert(db, &mut alert) {
            error!(error = %e, "Failed to persist alert");
        }
        if let Err(e) = append_jsonl_alert(jsonl_path, &alert) {
            error!(error = %e, "Failed to append JSONL alert");
        }
        if let Some(wh) = webhook {
            wh.spawn_send(alert.clone());
        }
        let _ = playbooks.evaluate_alert(&alert, db, webhook);
        let _ = ws_tx.send(WsEnvelope::Alert(Box::new(alert)));
    }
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

    if cli.agent_mode {
        let server_url = cli
            .server_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "--server-url <URL> is required when running with --agent-mode (e.g. --server-url http://10.0.4.11:8080)"
                )
            })?
            .to_string();

        let agent_id = cli
            .agent_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cfg.general.node_name)
            .to_string();

        let hostname = std::env::var("HOSTNAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| cfg.general.node_name.clone());

        let metrics = Arc::new(CollectorMetrics::default());
        let collectors = CollectorRegistry::default();
        let checkpoints = CheckpointStore::load(PathBuf::from(&cfg.storage.checkpoint_file));
        let (raw_tx, raw_rx) = mpsc::channel(cfg.general.channel_capacity);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let start_time = Instant::now();

        spawn_collectors(
            &cli,
            &cfg,
            &raw_tx,
            &metrics,
            &collectors,
            &checkpoints,
            &shutdown_rx,
        )
        .await;

        let shipper = AgentShipper::new(AgentShipperConfig {
            server_url,
            agent_id,
            hostname,
            os_info: detect_os_info(),
            ip_addr: "127.0.0.1".to_string(),
            api_token: cfg.api.api_token.clone(),
            batch_size: cfg.storage.batch_insert_size,
            batch_flush_ms: cfg.storage.batch_flush_ms,
        })?;

        return run_agent_loop(
            shipper,
            raw_rx,
            metrics,
            checkpoints,
            shutdown_tx,
            start_time,
        )
        .await;
    }

    let mut rules = load_rules_dir(&cfg.engine.rules_dir)?;
    if cli.validate_rules {
        info!(count = rules.len(), "All rules validated successfully");
        return Ok(());
    }

    let bind_addr = cli.bind.clone().unwrap_or_else(|| cfg.api.bind_addr.clone());
    if cfg.api.enabled {
        validate_api_bind_security(&bind_addr, &cfg.api.api_token, cli.allow_insecure_bind)?;
        if cli.allow_insecure_bind
            && !is_loopback_bind_addr(&bind_addr)
            && cfg.api.api_token.trim().is_empty()
        {
            warn!(
                bind = %bind_addr,
                "API server binding to non-loopback address without authentication (--allow-insecure-bind)"
            );
        }
    }

    let intel = IocStore::load(&cfg.engine.intel_file, &cfg.engine.allowlist_file)?;
    let db = Database::open(&cfg.storage.db_path)?;
    for rule in &rules {
        if let Err(e) = rules_repo::upsert_rule(&db, &rule.def, false) {
            error!(rule_id = %rule.def.id, error = %e, "Failed to persist rule definition");
        }
    }
    if let Ok(custom_rules) = rules_repo::list_custom_rules(&db) {
        for def in custom_rules {
            if !rules.iter().any(|r| r.def.id == def.id) {
                if let Ok(compiled) = CompiledRule::compile(def) {
                    rules.push(compiled);
                }
            }
        }
    }

    let rules_arc = Arc::new(RwLock::new(rules));
    let intel_arc = Arc::new(RwLock::new(intel));
    let metrics = Arc::new(CollectorMetrics::default());
    let collectors = CollectorRegistry::default();
    let playbooks = PlaybookEngine::load_from_file(
        &cfg.playbooks.playbooks_file,
        cfg.playbooks.enabled,
        cfg.playbooks.dry_run,
    );
    let checkpoints = CheckpointStore::load(PathBuf::from(&cfg.storage.checkpoint_file));

    let (raw_tx, mut raw_rx) = mpsc::channel(cfg.general.channel_capacity);
    let (canonical_tx, mut canonical_rx) = mpsc::channel(cfg.general.channel_capacity);
    let (ws_tx, _) = broadcast::channel::<WsEnvelope>(512);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let start_time = Instant::now();

    spawn_collectors(
        &cli,
        &cfg,
        &raw_tx,
        &metrics,
        &collectors,
        &checkpoints,
        &shutdown_rx,
    )
    .await;

    if cli.simulate {
        let tx = canonical_tx.clone();
        let db_sim = db.clone();
        let m = metrics.clone();
        let ms = cli.simulate_interval_ms;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            run_distributed_attack_simulation(tx, db_sim, m, ms).await;
        });
    }

    if cfg.api.enabled {
        let app_state = AppState {
            db: db.clone(),
            rules: rules_arc.clone(),
            ws_tx: ws_tx.clone(),
            raw_tx: raw_tx.clone(),
            canonical_tx,
            metrics: metrics.clone(),
            collectors: collectors.clone(),
            playbooks: playbooks.clone(),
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

    let today = chrono::Utc::now().format("%Y%m%d").to_string();
    let initial_seq = incidents_repo::next_incident_seq_for_date(&db, &today).unwrap_or(1);
    let mut engine =
        DetectionEngine::new_with_incident_seq(rules_arc, intel_arc, &cfg.engine, initial_seq);
    let mut gc_timer = interval(Duration::from_secs(cfg.engine.window_gc_interval_secs));
    let mut flush_timer = interval(Duration::from_millis(cfg.storage.batch_flush_ms.max(50)));
    let batch_size = cfg.storage.batch_insert_size.max(1);
    let mut event_batch: Vec<CanonicalEvent> = Vec::with_capacity(batch_size);
    let jsonl_path = cfg.alerts.jsonl_output.clone();
    let webhook =
        WebhookDispatcher::from_config(&cfg.alerts.webhook_url, &cfg.alerts.webhook_min_severity);
    let default_host = cfg.general.node_name.clone();

    let mut shutdown_main = shutdown_rx.clone();
    if cli.tui {
        let db_tui = db.clone();
        let m_tui = metrics.clone();
        let col_tui = collectors.clone();
        let stx = shutdown_tx.clone();
        tokio::spawn(async move {
            if let Err(e) = ui::run_tui(db_tui, m_tui, col_tui, start_time, stx).await {
                error!(error = %e, "TUI exited with error");
            }
        });
    }

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "Rust Sentinel Enterprise pipeline active. Press Ctrl+C to stop."
    );
    loop {
        tokio::select! {
            _ = shutdown_main.changed() => {
                if *shutdown_main.borrow() {
                    info!("Shutdown signal received from TUI; flushing pending events and checkpoints...");
                    if !event_batch.is_empty() {
                        if let Err(e) = events_repo::insert_events_batch(&db, &event_batch) {
                            error!(error = %e, "Failed to flush final event batch");
                        }
                        event_batch.clear();
                    }
                    let _ = checkpoints.persist().await;
                    break;
                }
            }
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
                let _ = agents_repo::mark_stale_agents_offline(&db, agents_repo::DEFAULT_STALE_AFTER_SECS);
                let _ = checkpoints.persist().await;
            }
            Some(raw) = raw_rx.recv() => {
                let event = parser::parse_event(raw, &default_host);
                handle_canonical_event(
                    event,
                    &mut event_batch,
                    batch_size,
                    &db,
                    &mut engine,
                    &ws_tx,
                    &jsonl_path,
                    webhook.as_ref(),
                    &playbooks,
                )
                .await;
            }
            Some(event) = canonical_rx.recv() => {
                handle_canonical_event(
                    event,
                    &mut event_batch,
                    batch_size,
                    &db,
                    &mut engine,
                    &ws_tx,
                    &jsonl_path,
                    webhook.as_ref(),
                    &playbooks,
                )
                .await;
            }
        }
    }
    Ok(())
}
