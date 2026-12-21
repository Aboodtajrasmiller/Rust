# Rust Sentinel Enterprise v2.1.0

Self-contained SIEM, real-time detection engine, kill-chain correlator, interactive TUI, and embedded Web SOC Command Portal written in Rust.

## Features

- **Multi-source ingestion**: `systemd-journald` (JSON, graceful fallback), rotating log file tailer (inode + `copytruncate` safe, UTF-8 safe), RFC 3164/5424 UDP/TCP syslog, and REST `POST /api/ingest`.
- **Smart normalization**: OpenSSH (IPv4/IPv6 validated), `sudo`/PAM (`actor` vs `target` separated), `useradd`/`usermod`, Nginx/Apache combined (bounded multi-pass URL decode), and structured JSON logs.
- **Detection & Kill-Chain Correlation**: 15 MITRE ATT&CK rules matching raw logs, decoded HTTP paths, and user agents; sliding-window thresholds; bounded cooldown dedup; threat intel enrichment (IP, CIDR, user, user-agent); allowlist suppression; retroactive incident linking across multi-stage attacks.
- **Storage & Audit**: SQLite WAL mode with forward-compatible schema migrations, batched transactional inserts, SQL-side alert/event filtering, true SQL aggregates, retention purging, DB-persisted custom rules & hit counts, and an immutable analyst `audit_log`.
- **Security**: Optional constant-time Bearer/`X-API-Key` token authentication (`api_token` or `SENTINEL_API_TOKEN`), configured CORS origin allowlist, security response headers, and CSV formula-injection neutralization.
- **Alerting & Exports**: JSONL stream, async Discord/Slack/JSON webhooks, executive Markdown report, and CSV export.
- **Dual UIs**: Zero-dependency embedded **Web SOC Command Portal** (6 tabs, live WebSocket stream, EPS sparkline, MITRE matrix, Event Explorer, Rule Studio & Regex Lab, Intel & Audit) and an interactive **Ratatui TUI** (`--tui`).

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
--config <PATH>            Config file (default: config.toml; relative paths resolve next to config)
-l, --log-file <PATH>      Additional log file to tail (repeatable)
--from-start               Backfill existing journald/file lines on startup
--no-journald              Disable systemd-journald collector (great for non-root/containers)
--enable-syslog            Enable UDP (5140) and TCP (5141) syslog listeners
--simulate                 Launch synthetic attack scenario on startup
--scenario <NAME>          full | ssh_bruteforce | web_owasp | privesc
--bind <ADDR>              Override API bind address (e.g. 0.0.0.0:8080)
--tui                      Launch live Ratatui terminal console
--validate-rules           Validate all rules in rules/ and exit
```

## Production Deployment (systemd)

```bash
sudo useradd -r -s /usr/sbin/nologin -G systemd-journal sentinel
sudo cp -r . /opt/rust-sentinel-enterprise
sudo chown -R sentinel:sentinel /opt/rust-sentinel-enterprise/data /opt/rust-sentinel-enterprise/intel
sudo cp deploy/rust-sentinel.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now rust-sentinel
```
