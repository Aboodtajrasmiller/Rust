use crate::collector::{try_emit, CollectorMetrics, CollectorRegistry};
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
    collectors: CollectorRegistry,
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
                collectors
                    .set_status("journald", "ERROR", Some(format!("journalctl spawn failed: {}", e)))
                    .await;
                sleep(Duration::from_secs(backoff_secs)).await;
                backoff_secs = (backoff_secs * 2).min(30);
                continue;
            }
        };
        backoff_secs = 1;
        collectors
            .set_status("journald", "ACTIVE", Some("Streaming systemd-journald".into()))
            .await;

        let Some(stdout) = child.stdout.take() else {
            error!("Failed to capture journalctl stdout");
            collectors
                .set_status("journald", "ERROR", Some("Failed to capture journalctl stdout".into()))
                .await;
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
                    collectors
                        .set_status("journald", "ERROR", Some("journalctl stream ended (EOF); restarting".into()))
                        .await;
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
                    collectors
                        .set_status("journald", "ERROR", Some(format!("journalctl read error: {}", e)))
                        .await;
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
