# Rust Sentinel Enterprise v2.1.0

Self-contained SIEM, real-time detection engine, kill-chain correlator, interactive TUI, and embedded Web SOC Command Portal written in Rust.

## Features

- **Multi-source ingestion**: `systemd-journald` (JSON, graceful fallback), rotating log file tailer (inode + `copytruncate` safe, UTF-8 safe), RFC 3164/5424 UDP/TCP syslog, and REST `POST /api/ingest`.
- **Smart normalization**: OpenSSH (IPv4/IPv6 validated), `sudo`/PAM (`actor` vs `target` separated), `useradd`/`usermod`, Nginx/Apache combined (bounded multi-pass URL decode), and structured JSON logs.
- **Detection & Kill-Chain Correlation**: 14 MITRE ATT&CK rules matching raw logs, decoded HTTP paths, and user agents; sliding-window thresholds; bounded cooldown dedup; threat intel enrichment (IP, user, user-agent); allowlist suppression; incident correlation across multi-stage attacks.
- **Storage & Audit**: SQLite WAL mode with foreign-key enforcement, batched transactional inserts (flushed automatically before alert inserts), SQL-side event filtering, retention purging, DB-persisted custom rules & hit counts (reloaded on startup and hot-reload), and an immutable analyst `audit_log`.
- **Security**: Optional constant-time Bearer/`X-API-Key` token authentication (`api_token` or `SENTINEL_API_TOKEN`), configured CORS origin allowlist, security response headers, and CSV formula-injection neutralization.
- **Alerting & Exports**: JSONL stream, async Discord/Slack/JSON webhooks, executive Markdown report, and CSV export.
- **Dual UIs**: Zero-dependency embedded **Web SOC Command Portal** (6 tabs: Live Alerts, Incidents, Event Explorer, Analytics & MITRE, Rule Studio & Regex Lab, Collectors & Audit, plus live WebSocket stream & optional API token auth) and an interactive **Ratatui TUI** (`--tui`).

## Quick Start (non-root lab)

```bash
cargo test
cargo build --release
./target/release/rust-sentinel-enterprise --no-journald --simulate
# Open http://127.0.0.1:8080
```

### Launch with Interactive TUI

```bash
./target/release/rust-sentinel-enterprise --no-journald --simulate --tui
```

### Useful Flags

```text
--config <PATH>            Config file (default: config.toml)
-l, --log-file <PATH>      Additional log file to tail (repeatable)
--from-start               Backfill existing journald/file lines on startup
--no-journald              Disable systemd-journald collector (great for non-root/containers)
--enable-syslog            Enable UDP (5140) and TCP (5141) syslog listeners
--simulate                 Launch synthetic attack scenario on startup
--simulate-interval-ms <N> Delay between simulated events in ms (default: 350)
--bind <ADDR>              Override API bind address (e.g. 0.0.0.0:8080)
--tui                      Launch live Ratatui terminal console
--validate-rules           Validate all rules in rules/ and exit
```

### Ingest a Custom Event via REST API

```bash
curl -X POST http://127.0.0.1:8080/api/ingest \
  -H 'Content-Type: application/json' \
  -d '{"raw_message":"Failed password for root from 203.0.113.55 port 22 ssh2","service":"sshd"}'
```
