use crate::collector::{try_emit, CollectorMetrics, CollectorRegistry};
use crate::models::{RawEvent, SourceType};
use chrono::Utc;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::Sender;
use tokio::sync::watch;
use tracing::{error, info, warn};

const MAX_SYSLOG_BYTES: usize = 65_536;

pub async fn run_syslog_udp(
    bind_addr: String,
    tx: Sender<RawEvent>,
    metrics: Arc<CollectorMetrics>,
    registry: CollectorRegistry,
    mut shutdown: watch::Receiver<bool>,
) {
    let name = format!("syslog-udp:{}", bind_addr);
    let socket = match UdpSocket::bind(&bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            error!(bind = %bind_addr, error = %e, "Failed to bind syslog UDP socket");
            registry.set_status(&name, "UNAVAILABLE", Some(format!("Bind failed: {}", e))).await;
            return;
        }
    };
    info!(bind = %bind_addr, "Syslog UDP collector listening");
    registry.set_status(&name, "ACTIVE", Some(format!("UDP listening on {}", bind_addr))).await;

    let mut buf = vec![0u8; MAX_SYSLOG_BYTES];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    registry.set_status(&name, "STOPPED", None).await;
                    return;
                }
            }
            res = socket.recv_from(&mut buf) => {
                match res {
                    Ok((len, peer)) => {
                        let raw = String::from_utf8_lossy(&buf[..len]);
                        for line in raw.lines() {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            let event = parse_syslog_datagram(trimmed, peer.ip().to_string(), "syslog-udp");
                            if !try_emit(&tx, event, &metrics) && tx.is_closed() {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        warn!(error = %e, "Syslog UDP recv error");
                    }
                }
            }
        }
    }
}

pub async fn run_syslog_tcp(
    bind_addr: String,
    tx: Sender<RawEvent>,
    metrics: Arc<CollectorMetrics>,
    registry: CollectorRegistry,
    mut shutdown: watch::Receiver<bool>,
) {
    let name = format!("syslog-tcp:{}", bind_addr);
    let listener = match TcpListener::bind(&bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(bind = %bind_addr, error = %e, "Failed to bind syslog TCP socket");
            registry.set_status(&name, "UNAVAILABLE", Some(format!("Bind failed: {}", e))).await;
            return;
        }
    };
    info!(bind = %bind_addr, "Syslog TCP collector listening");
    registry.set_status(&name, "ACTIVE", Some(format!("TCP listening on {}", bind_addr))).await;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    registry.set_status(&name, "STOPPED", None).await;
                    return;
                }
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let tx = tx.clone();
                        let metrics = metrics.clone();
                        let mut conn_shutdown = shutdown.clone();
                        let peer_ip = peer.ip().to_string();
                        tokio::spawn(async move {
                            let mut reader = BufReader::new(stream);
                            let mut line = String::new();
                            loop {
                                line.clear();
                                tokio::select! {
                                    _ = conn_shutdown.changed() => break,
                                    read = reader.read_line(&mut line) => {
                                        match read {
                                            Ok(0) | Err(_) => break,
                                            Ok(_) => {
                                                let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
                                                if !trimmed.is_empty() {
                                                    let safe = crate::collector::file_tailer::truncate_utf8(trimmed, MAX_SYSLOG_BYTES);
                                                    let event = parse_syslog_datagram(safe, peer_ip.clone(), "syslog-tcp");
                                                    if !try_emit(&tx, event, &metrics) && tx.is_closed() {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    }
                    Err(e) => {
                        warn!(error = %e, "Syslog TCP accept error");
                    }
                }
            }
        }
    }
}

/// Parses RFC 3164 `<PRI>Mmm dd hh:mm:ss host app[pid]: msg` and RFC 5424 `<PRI>1 ts host app procid msgid ... msg`
pub fn parse_syslog_datagram(line: &str, peer_host: String, source_name: &str) -> RawEvent {
    let body = if let Some(rest) = line.strip_prefix('<') {
        if let Some(end) = rest.find('>') {
            rest[end + 1..].trim_start()
        } else {
            line
        }
    } else {
        line
    };

    let (host, service, pid, msg) = parse_syslog_header(body).unwrap_or((peer_host, None, None, body.to_string()));
    RawEvent {
        source_type: SourceType::Syslog,
        source_name: source_name.to_string(),
        host: Some(host),
        service,
        pid,
        raw_message: msg,
        received_at: Utc::now(),
    }
}

fn parse_syslog_header(body: &str) -> Option<(String, Option<String>, Option<u32>, String)> {
    // RFC 5424 starts with version digit followed by space, e.g. "1 2026-12-20T... host app procid msgid - msg"
    let parts: Vec<&str> = body.splitn(8, ' ').collect();
    if parts.len() >= 7 && parts[0] == "1" && parts[1].contains('T') {
        let host = if parts[2] == "-" { "unknown" } else { parts[2] }.to_string();
        let service = (parts[3] != "-").then(|| parts[3].to_string());
        let pid = parts[4].parse::<u32>().ok();
        let mut msg = parts.get(7).copied().unwrap_or("").to_string();
        if msg.starts_with('[') {
            if let Some(idx) = msg.find("] ") {
                msg = msg[idx + 2..].to_string();
            }
        } else if let Some(stripped) = msg.strip_prefix("- ") {
            msg = stripped.to_string();
        }
        return Some((host, service, pid, msg));
    }

    // RFC 3164: "Dec 20 11:20:01 host sshd[1234]: Failed password..."
    let rfc3164: Vec<&str> = body.splitn(6, ' ').collect();
    if rfc3164.len() >= 5 {
        let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
        if months.contains(&rfc3164[0]) {
            let offset = if rfc3164[1].is_empty() { 1 } else { 0 };
            let host = rfc3164.get(3 + offset)?.to_string();
            let rest = if offset == 0 {
                body.splitn(5, ' ').nth(4)?
            } else {
                body.splitn(6, ' ').nth(5)?
            };
            if let Some((tag, msg)) = rest.split_once(": ") {
                let (svc, pid) = if let Some((s, p_end)) = tag.split_once('[') {
                    let pid = p_end.trim_end_matches(']').parse::<u32>().ok();
                    (Some(s.to_string()), pid)
                } else {
                    (Some(tag.to_string()), None)
                };
                return Some((host, svc, pid, msg.to_string()));
            }
            return Some((host, None, None, rest.to_string()));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::parse_syslog_datagram;

    #[test]
    fn syslog_parses_rfc3164_and_rfc5424() {
        let ev3164 = parse_syslog_datagram(
            "<34>Dec 20 11:20:01 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 22",
            "10.0.0.1".into(),
            "syslog-udp",
        );
        assert_eq!(ev3164.host.as_deref(), Some("web01"));
        assert_eq!(ev3164.service.as_deref(), Some("sshd"));
        assert_eq!(ev3164.pid, Some(1234));
        assert!(ev3164.raw_message.contains("Failed password"));

        let ev5424 = parse_syslog_datagram(
            "<165>1 2026-12-20T11:20:01Z fw01 kernel - - - [meta k=\"v\"] DROP IN=eth0 SRC=198.51.100.9",
            "10.0.0.2".into(),
            "syslog-tcp",
        );
        assert_eq!(ev5424.host.as_deref(), Some("fw01"));
        assert_eq!(ev5424.service.as_deref(), Some("kernel"));
        assert!(ev5424.raw_message.contains("DROP IN=eth0"));
    }
}
