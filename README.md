# Rust Sentinel Enterprise v3.0.0

Self-contained distributed SIEM, real-time MITRE ATT&CK detection engine, kill-chain correlator, automated response playbook engine, interactive Ratatui TUI, and embedded Monochrome Obsidian 3D Web SOC Command Portal written in Rust.

## Architecture

```mermaid
flowchart LR
    subgraph Fleet["Remote Nodes (--agent-mode)"]
        A1["web-node-01\n(journald / nginx)"]
        A2["db-node-02\n(auditd / syslog)"]
        A3["parrot-gw\n(ufw / edge logs)"]
    end

    subgraph Central["Rust Sentinel Central Collector (Axum + Tokio)"]
        API["Axum REST & WS API\n/api/v1/ingest/batch\n/api/v1/agents/heartbeat\n/ws/live"]
        PARSE["Normalization Parsers\nOpenSSH • Sudo/PAM • Nginx • JSON"]
        ENGINE["Detection & Kill-Chain Engine\n14 MITRE ATT&CK Rules\nIOC Enrichment • Sliding Windows"]
        DB[("SQLite WAL + FK\nevents • alerts • incidents\nagents • quarantined_ips • audit_log")]
        PB["Playbook Engine\n(dry_run = true default)\nquarantine_ip • webhook • tag_incident"]
    end

    subgraph SOC["Analyst Interfaces"]
        WEB["3D Web SOC Portal\n(Monochrome Obsidian + Three.js)\n⌘K Palette • J/K/Enter Triage"]
        TUI["Ratatui Terminal Console\n(--tui)\nAlerts • Incidents • Collectors • Agents"]
    end

    A1 & A2 & A3 -->|"HTTPS / rustls-tls\nBearer Auth + Backoff"| API
    API --> PARSE --> ENGINE
    ENGINE --> DB
    ENGINE --> PB --> DB
    DB --> WEB
    DB --> TUI
    API -.->|"Real-time WS frames"| WEB
```

## Key Capabilities

- **Distributed Agent + Central Collector Mode (`v3.0.0`):** Run lightweight `--agent-mode` shippers on remote hosts (`--server-url`, `--agent-id`) with pure-Rust TLS (`rustls-tls`), batched event shipping, exponential backoff retries (`500ms → 15s`), periodic heartbeats, and automatic stale-agent `OFFLINE` detection.
- **Hardened Non-Loopback Auth:** Constant-time `Authorization: Bearer` / `X-API-Key` validation, CORS origin allowlisting, security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), and fail-fast startup protection refusing unauthenticated non-loopback binds unless `--allow-insecure-bind` is explicitly passed.
- **Detection & Kill-Chain Correlation:** 14 MITRE ATT&CK rules across SSH, Linux privilege escalation, firewall tampering, and OWASP web attacks with sliding-window thresholds, bounded cooldown dedup, IOC elevation, and multi-stage incident correlation.
- **Safe Automated Playbooks & Executive Reports:** Configurable JSON playbooks (`playbooks/default_playbooks.json`) with `dry_run = true` default, immutable `audit_log` trail, IP quarantine management, and per-incident Markdown/JSON executive reports (`/api/v1/incidents/:id/report?format=md|json`).
- **Dual Analyst Interfaces:**
  - **Embedded Web SOC Portal (`web/index.html`):** Monochrome Obsidian aesthetic, interactive 3D Threat Topology Core (curved live attack arcs, clickable node filter tags, hover raycasting, zoom damping), `⌘K` / `Ctrl+K` Command Palette, keyboard-first SOC triage (`J`/`K`/`Enter`, `1–6`, `/`, `R`, `Esc`), interactive MITRE ATT&CK matrix, formula-safe CSV export, and graceful `DEMO MODE` fallback.
  - **Ratatui TUI (`--tui`):** Real-time terminal console with Alerts, Incidents, Collectors, and Agents tabs.

---

## Quick Start

### 1. Single-Node Mode (Local Lab / Demo)

```bash
cargo test --locked
cargo build --release
./target/release/rust-sentinel-enterprise --no-journald --simulate
# Open http://127.0.0.1:8080
```

Launch with the interactive Ratatui TUI alongside the Web SOC portal:

```bash
./target/release/rust-sentinel-enterprise --no-journald --simulate --tui
```

### 2. Distributed Agent + Central Collector Mode

**On the Central SOC Server** (non-loopback bind requires `SENTINEL_API_TOKEN` or `api.api_token` in `config.toml`):

```bash
export SENTINEL_API_TOKEN="change-me-to-a-strong-secret"
./target/release/rust-sentinel-enterprise \
  --bind 0.0.0.0:8080 \
  --no-journald
```

**On each Remote Linux / Parrot OS Host (`--agent-mode`):**

```bash
export SENTINEL_API_TOKEN="change-me-to-a-strong-secret"
./target/release/rust-sentinel-enterprise \
  --agent-mode \
  --server-url http://10.0.4.11:8080 \
  --agent-id web-node-01 \
  -l /var/log/nginx/access.log
```

### CLI Flags

```text
--config <PATH>            Config file (default: config.toml)
-l, --log-file <PATH>      Additional log file to tail (repeatable)
--from-start               Backfill existing journald/file lines on startup
--no-journald              Disable systemd-journald collector (great for non-root/containers)
--enable-syslog            Enable UDP (5140) and TCP (5141) syslog listeners
--simulate                 Launch multi-stage attack simulation across 3 nodes
--simulate-interval-ms <N> Delay between simulated events in ms (default: 350)
--bind <ADDR>              Override API bind address (e.g. 0.0.0.0:8080)
--allow-insecure-bind      Explicitly allow non-loopback bind without an API token
--agent-mode               Run as a remote collector/shipper agent
--server-url <URL>         Central collector base URL (required with --agent-mode)
--agent-id <ID>            Agent identifier (defaults to general.node_name)
--tui                      Launch live Ratatui terminal console
--validate-rules           Validate all rules in rules/ and exit
```

---

## REST & WebSocket API

| Endpoint | Method | Purpose |
|---|---|---|
| `/api/health` | `GET` | Public liveness, version, uptime, DB check |
| `/api/stats` | `GET` | EPS, totals, severity counts, top IPs, MITRE coverage |
| `/api/alerts`, `/api/alerts/:id` | `GET`, `PATCH` | List alerts & analyst triage (`status`, `assignee`, `analyst_notes`) |
| `/api/events`, `/api/events/:id` | `GET` | Normalized event search (`q`, `src_ip`, `service`, `action`, `agent_id`) |
| `/api/incidents`, `/api/incidents/:id` | `GET`, `PATCH` | Correlated kill-chain incidents & status/summary updates |
| `/api/rules`, `/api/rules/reload`, `/api/rules/test` | `GET`, `POST` | Inspect/add rules, hot reload from disk, test Rust regex |
| `/api/collectors`, `/api/audit` | `GET` | Collector health & append-only immutable `audit_log` |
| `/api/ingest`, `/api/simulate` | `POST` | Single raw event ingest & multi-stage attack simulation |
| `/api/export/markdown`, `/api/export/csv` | `GET` | Global Markdown & formula-safe CSV exports |
| `/api/v1/ingest/batch` | `POST` | Distributed agent normalized batch ingestion (2 MiB limit) |
| `/api/v1/agents/heartbeat`, `/api/v1/agents` | `POST`, `GET` | Agent heartbeats & connected fleet listing with stale offline detection |
| `/api/v1/playbooks`, `/api/v1/playbooks/mode` | `GET`, `POST` | Playbook run stats & runtime `dry_run` safe-mode toggle |
| `/api/v1/quarantine`, `/api/v1/quarantine/:ip` | `POST`, `DELETE` | Manual IP quarantine & release (audit-logged) |
| `/api/v1/incidents/:id/report?format=md\|json` | `GET` | Executive per-incident report (timeline, MITRE, IOCs, agents, playbooks) |
| `/ws/live` | `WS` | Live `telemetry`, `alert`, `incident_updated`, and `collector_status` frames |

---

## 3-Minute Live University Defense Demo Script

### Minute 0:00 – 1:00 — Launch & Security Posture
1. Start the platform in single-node lab mode with TUI enabled:
   ```bash
   ./target/release/rust-sentinel-enterprise --no-journald --tui
   ```
2. Open `http://127.0.0.1:8080` in the browser. Point out:
   - Single-binary Rust deployment (zero external database server — embedded SQLite WAL with Foreign Keys).
   - Non-loopback fail-fast security: briefly mention that binding `0.0.0.0:8080` without `SENTINEL_API_TOKEN` is rejected at startup.
   - Live telemetry bus (`/ws/live`), real-time EPS chart, and the interactive 3D Threat Topology Core (`web-node-01`, `db-node-02`, `parrot-gw`).

### Minute 1:00 – 2:00 — Multi-Stage Attack Simulation & Playbooks
1. Click **Simulate Attack** (or press `⌘K` / `Ctrl+K` → `Run Attack Simulation`).
2. Watch the live multi-stage intrusion unfold in real time:
   - **Stage 1 (`web-node-01`):** SSH brute force (`AUTH-SSH-001`) escalating to a compromised root login (`AUTH-SSH-002`).
   - **Stage 2 (`db-node-02`):** Sudo `/etc/shadow` permission tamper (`SYS-003`) and `curl | bash` cradle (`EXEC-001`).
   - **Stage 3 (`parrot-gw` & `web-node-01`):** UFW port `4444/tcp` C2 rule modification (`NET-001`) plus OWASP SQLi/Traversal/Command Injection probes (`WEB-001`–`WEB-004`).
3. Highlight the **3D curved amber attack arcs** hitting each target node, then click a 3D node tag (e.g., `db-node-02`) to instantly scope Alerts & Log Explorer to that host.
4. Press `6` (**Agents & Audit**) to show all 3 nodes online, Playbooks running in safe **Dry-Run Mode**, and every `PLAYBOOK_DRY_RUN` trigger recorded in the immutable `audit_log`.

### Minute 2:00 – 3:00 — Keyboard Triage, MITRE Matrix & Executive Export
1. Press `1` to return to **Overview**, use `J`/`K` to highlight a `CRITICAL` alert, press `Enter` to open the **Forensics Slide-Over Drawer**, add investigation notes, and save (`PATCH /api/alerts/:id`).
2. Press `5` (**Detections Map**) and click a MITRE ATT&CK tactic tile (e.g., `Privilege Escalation`) to filter matching rules and alerts in-place.
3. Press `2` (**Incidents**) and click **Export `.MD`** (`GET /api/v1/incidents/:id/report?format=md`) to download the executive report containing affected agents, MITRE techniques, IOCs, event timeline, and playbook audit trail.
4. Switch briefly to the terminal to show the live **Ratatui TUI** (`Tab` through `Alerts → Incidents → Collectors → Agents`) mirroring the exact same SQLite WAL state.
