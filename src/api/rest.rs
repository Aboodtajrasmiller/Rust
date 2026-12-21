use crate::api::AppState;
use crate::collector::simulator::run_attack_simulation;
use crate::collector::try_emit;
use crate::engine::rule_loader::{load_rules_dir, CompiledRule};
use crate::models::{AlertStatus, IncidentStatus, RawEvent, RuleDefinition, SourceType};
use crate::reporter::{csv_export, markdown};
use crate::storage::events_repo::EventFilter;
use crate::storage::{alerts_repo, audit_repo, events_repo, incidents_repo, rules_repo};
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    Json,
};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;

pub async fn serve_portal() -> impl IntoResponse {
    Html(include_str!("../../web/index.html"))
}

pub async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    let (ingested, dropped) = state.metrics.snapshot();
    Json(json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": state.start_time.elapsed().as_secs(),
        "events_ingested": ingested,
        "events_dropped": dropped,
        "db_ok": events_repo::count_events(&state.db).is_ok()
    }))
}

pub async fn stats_handler(State(state): State<AppState>) -> impl IntoResponse {
    let total_events = events_repo::count_events(&state.db).unwrap_or(0);
    let alerts = alerts_repo::list_recent_alerts(&state.db, 500).unwrap_or_default();
    let open_incidents = incidents_repo::count_open_incidents(&state.db).unwrap_or(0);
    let mut sev_counts: HashMap<String, usize> = HashMap::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut mitre_counts: HashMap<String, usize> = HashMap::new();
    for a in &alerts {
        *sev_counts.entry(a.severity.to_string()).or_insert(0) += 1;
        if let Some(ref ip) = a.src_ip {
            *ip_counts.entry(ip.clone()).or_insert(0) += 1;
        }
        *mitre_counts.entry(a.mitre_tactic.clone()).or_insert(0) += 1;
    }
    let mut top_ips: Vec<(String, usize)> = ip_counts.into_iter().collect();
    top_ips.sort_by_key(|a| std::cmp::Reverse(a.1));
    top_ips.truncate(10);
    let uptime = state.start_time.elapsed().as_secs_f64().max(1.0);
    let (ingested, dropped) = state.metrics.snapshot();
    Json(json!({
        "eps": ((ingested as f64 / uptime) * 10.0).round() / 10.0,
        "total_events": total_events,
        "total_alerts": alerts.len(),
        "open_incidents": open_incidents,
        "dropped_events": dropped,
        "severity_counts": sev_counts,
        "top_ips": top_ips,
        "mitre_coverage": mitre_counts
    }))
}

pub async fn list_collectors_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.collectors.snapshot().await)
}

#[derive(Deserialize)]
pub struct EventQuery {
    pub limit: Option<usize>,
    pub offset: Option<usize>,
    pub src_ip: Option<String>,
    pub service: Option<String>,
    pub action: Option<String>,
    pub q: Option<String>,
}

pub async fn search_events_handler(
    State(state): State<AppState>,
    Query(query): Query<EventQuery>,
) -> impl IntoResponse {
    let filter = EventFilter {
        limit: query.limit.unwrap_or(100),
        offset: query.offset.unwrap_or(0),
        src_ip: query.src_ip,
        service: query.service,
        action: query.action,
        q: query.q,
    };
    match events_repo::search_events(&state.db, &filter) {
        Ok(events) => Json(events).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn get_event_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match events_repo::get_event_by_id(&state.db, &id) {
        Ok(Some(ev)) => Json(ev).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Event not found" }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct AlertQuery {
    pub limit: Option<usize>,
    pub severity: Option<String>,
    pub q: Option<String>,
}

pub async fn list_alerts_handler(
    State(state): State<AppState>,
    Query(query): Query<AlertQuery>,
) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(100).min(500);
    let mut alerts = match alerts_repo::list_recent_alerts(&state.db, limit) {
        Ok(a) => a,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    };
    if let Some(sev) = query.severity.as_deref() {
        let u = sev.to_uppercase();
        alerts.retain(|a| a.severity.to_string() == u);
    }
    if let Some(q) = query.q.as_deref() {
        let ql = q.to_lowercase();
        alerts.retain(|a| {
            a.rule_name.to_lowercase().contains(&ql)
                || a.raw_log.to_lowercase().contains(&ql)
                || a.src_ip.as_deref().map(|ip| ip.contains(&ql)).unwrap_or(false)
        });
    }
    Json(alerts).into_response()
}

#[derive(Deserialize)]
pub struct TriagePayload {
    pub status: Option<AlertStatus>,
    pub assignee: Option<String>,
    pub analyst_notes: Option<String>,
}

pub async fn triage_alert_handler(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(payload): Json<TriagePayload>,
) -> impl IntoResponse {
    let actor = payload.assignee.clone().unwrap_or_else(|| "analyst".into());
    match alerts_repo::update_alert_triage(
        &state.db,
        id,
        payload.status,
        payload.assignee.clone(),
        payload.analyst_notes.clone(),
    ) {
        Ok(true) => {
            let _ = audit_repo::record_audit(
                &state.db,
                &actor,
                "TRIAGE_ALERT",
                &id.to_string(),
                Some(json!({
                    "status": payload.status.map(|s| s.to_string()),
                    "assignee": payload.assignee,
                    "notes_updated": payload.analyst_notes.is_some()
                })),
            );
            (StatusCode::OK, Json(json!({ "ok": true, "id": id }))).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Alert not found" }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn list_incidents_handler(State(state): State<AppState>) -> impl IntoResponse {
    match incidents_repo::list_incidents(&state.db) {
        Ok(incs) => Json(incs).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn get_incident_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match incidents_repo::get_incident_by_id(&state.db, &id) {
        Ok(Some(inc)) => Json(inc).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Incident not found" }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct IncidentUpdatePayload {
    pub status: Option<IncidentStatus>,
    pub summary: Option<String>,
}

pub async fn update_incident_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<IncidentUpdatePayload>,
) -> impl IntoResponse {
    match incidents_repo::update_incident(&state.db, &id, payload.status, payload.summary.clone()) {
        Ok(true) => {
            let _ = audit_repo::record_audit(
                &state.db,
                "analyst",
                "UPDATE_INCIDENT",
                &id,
                Some(json!({
                    "status": payload.status.map(|s| s.to_string()),
                    "summary_updated": payload.summary.is_some()
                })),
            );
            (StatusCode::OK, Json(json!({ "ok": true, "id": id }))).into_response()
        }
        Ok(false) => (StatusCode::NOT_FOUND, Json(json!({ "error": "Incident not found" }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

#[derive(Deserialize)]
pub struct AuditQuery {
    pub limit: Option<usize>,
}

pub async fn list_audit_handler(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(100);
    match audit_repo::list_audit_entries(&state.db, limit) {
        Ok(entries) => Json(entries).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn list_rules_handler(State(state): State<AppState>) -> impl IntoResponse {
    let rules = state.rules.read().await;
    let defs: Vec<RuleDefinition> = rules.iter().map(|r| r.def.clone()).collect();
    Json(defs)
}

pub async fn add_rule_handler(
    State(state): State<AppState>,
    Json(def): Json<RuleDefinition>,
) -> impl IntoResponse {
    let rule_id = def.id.clone();
    let compiled = match CompiledRule::compile(def) {
        Ok(c) => c,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let _ = rules_repo::upsert_rule(&state.db, &compiled.def, true);
    let _ = audit_repo::record_audit(
        &state.db,
        "analyst",
        "ADD_RULE",
        &rule_id,
        Some(json!({ "name": compiled.def.name, "severity": compiled.def.severity.to_string() })),
    );
    let mut rules = state.rules.write().await;
    rules.retain(|r| r.def.id != compiled.def.id);
    rules.push(compiled);
    (StatusCode::CREATED, Json(json!({ "ok": true, "id": rule_id }))).into_response()
}

pub async fn reload_rules_handler(State(state): State<AppState>) -> impl IntoResponse {
    match load_rules_dir(&state.rules_dir) {
        Ok(mut fresh) => {
            for r in &fresh {
                let _ = rules_repo::upsert_rule(&state.db, &r.def, false);
            }
            if let Ok(custom) = rules_repo::list_custom_rules(&state.db) {
                for def in custom {
                    if !fresh.iter().any(|r| r.def.id == def.id) {
                        if let Ok(compiled) = CompiledRule::compile(def) {
                            fresh.push(compiled);
                        }
                    }
                }
            }
            let count = fresh.len();
            *state.rules.write().await = fresh;
            let _ = audit_repo::record_audit(
                &state.db,
                "analyst",
                "RELOAD_RULES",
                "rules_dir",
                Some(json!({ "rules_loaded": count })),
            );
            (StatusCode::OK, Json(json!({ "ok": true, "rules_loaded": count }))).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct RegexTestPayload {
    pub pattern: String,
    pub sample_logs: Vec<String>,
}

#[derive(Serialize)]
pub struct RegexMatchResult {
    pub line: String,
    pub matched: bool,
    pub captures: HashMap<String, String>,
}

pub async fn test_rule_regex_handler(Json(payload): Json<RegexTestPayload>) -> impl IntoResponse {
    let re = match Regex::new(&payload.pattern) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    };
    let names: Vec<String> = re.capture_names().flatten().map(String::from).collect();
    let results: Vec<RegexMatchResult> = payload
        .sample_logs
        .into_iter()
        .map(|line| {
            let mut captures = HashMap::new();
            let matched = if let Some(caps) = re.captures(&line) {
                for name in &names {
                    if let Some(m) = caps.name(name) {
                        captures.insert(name.clone(), m.as_str().to_string());
                    }
                }
                true
            } else {
                false
            };
            RegexMatchResult {
                line,
                matched,
                captures,
            }
        })
        .collect();
    Json(results).into_response()
}

pub async fn simulate_handler(State(state): State<AppState>) -> impl IntoResponse {
    let tx = state.raw_tx.clone();
    let metrics = state.metrics.clone();
    tokio::spawn(async move {
        run_attack_simulation(tx, metrics, 250).await;
    });
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "message": "Simulation started" })))
}

#[derive(Deserialize)]
pub struct IngestPayload {
    pub raw_message: String,
    pub source_name: Option<String>,
    pub host: Option<String>,
    pub service: Option<String>,
    pub pid: Option<u32>,
}

pub async fn ingest_event_handler(
    State(state): State<AppState>,
    Json(payload): Json<IngestPayload>,
) -> impl IntoResponse {
    let message = payload.raw_message.trim();
    if message.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "raw_message cannot be empty" })),
        )
            .into_response();
    }
    let event = RawEvent {
        source_type: SourceType::Api,
        source_name: payload.source_name.unwrap_or_else(|| "api-ingest".into()),
        host: payload.host,
        service: payload.service,
        pid: payload.pid,
        raw_message: message.to_string(),
        received_at: Utc::now(),
    };
    if try_emit(&state.raw_tx, event, &state.metrics) {
        (StatusCode::ACCEPTED, Json(json!({ "ok": true, "accepted": true }))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Ingestion pipeline is full or unavailable" })),
        )
            .into_response()
    }
}

pub async fn export_markdown_handler(State(state): State<AppState>) -> impl IntoResponse {
    let alerts = alerts_repo::list_recent_alerts(&state.db, 500).unwrap_or_default();
    let incidents = incidents_repo::list_incidents(&state.db).unwrap_or_default();
    let md = markdown::render_markdown_report(&alerts, &incidents);
    (
        [
            (header::CONTENT_TYPE, "text/markdown; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"incident_report.md\""),
        ],
        md,
    )
}

pub async fn export_csv_handler(State(state): State<AppState>) -> impl IntoResponse {
    let alerts = alerts_repo::list_recent_alerts(&state.db, 1000).unwrap_or_default();
    let csv = csv_export::render_csv_report(&alerts);
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"alerts_export.csv\""),
        ],
        csv,
    )
}
