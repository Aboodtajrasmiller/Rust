use crate::api::AppState;
use crate::collector::simulator::run_attack_simulation;
use crate::engine::rule_loader::{load_rules_dir, CompiledRule};
use crate::models::{AlertStatus, RuleDefinition, Severity};
use crate::reporter::{csv_export, markdown};
use crate::storage::{alerts_repo, events_repo, incidents_repo};
use axum::{extract::{Path, Query, State}, http::{header, StatusCode}, response::{Html, IntoResponse}, Json};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

pub async fn serve_portal() -> impl IntoResponse { Html(include_str!("../../web/index.html")) }

pub async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    let (ingested, dropped) = state.metrics.snapshot();
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION"), "uptime_secs": state.start_time.elapsed().as_secs(), "events_ingested": ingested, "events_dropped": dropped, "db_ok": events_repo::count_events(&state.db).is_ok() }))
}

pub async fn stats_handler(State(state): State<AppState>) -> impl IntoResponse {
    let total_events = events_repo::count_events(&state.db).unwrap_or(0);
    let alerts = alerts_repo::list_recent_alerts(&state.db, 500).unwrap_or_default();
    let incidents = incidents_repo::list_incidents(&state.db).unwrap_or_default();
    let mut sev_counts: HashMap<String, usize> = HashMap::new();
    let mut ip_counts: HashMap<String, usize> = HashMap::new();
    let mut mitre_counts: HashMap<String, usize> = HashMap::new();
    for a in &alerts {
        *sev_counts.entry(a.severity.to_string()).or_insert(0) += 1;
        if let Some(ref ip) = a.src_ip { *ip_counts.entry(ip.clone()).or_insert(0) += 1; }
        *mitre_counts.entry(a.mitre_tactic.clone()).or_insert(0) += 1;
    }
    let mut top_ips: Vec<(String, usize)> = ip_counts.into_iter().collect();
    top_ips.sort_by(|a, b| b.1.cmp(&a.1));
    top_ips.truncate(10);
    let uptime = state.start_time.elapsed().as_secs_f64().max(1.0);
    let (ingested, dropped) = state.metrics.snapshot();
    Json(json!({ "eps": ((ingested as f64 / uptime) * 10.0).round() / 10.0, "total_events": total_events, "total_alerts": alerts.len(), "open_incidents": incidents.len(), "dropped_events": dropped, "severity_counts": sev_counts, "top_ips": top_ips, "mitre_coverage": mitre_counts }))
}

#[derive(Deserialize)]
pub struct AlertQuery { pub limit: Option<usize>, pub severity: Option<String>, pub q: Option<String> }

pub async fn list_alerts_handler(State(state): State<AppState>, Query(query): Query<AlertQuery>) -> impl IntoResponse {
    let limit = query.limit.unwrap_or(100).min(500);
    let mut alerts = match alerts_repo::list_recent_alerts(&state.db, limit) { Ok(a) => a, Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response() };
    if let Some(sev) = query.severity.as_deref() { let u = sev.to_uppercase(); alerts.retain(|a| a.severity.to_string() == u); }
    if let Some(q) = query.q.as_deref() {
        let ql = q.to_lowercase();
        alerts.retain(|a| a.rule_name.to_lowercase().contains(&ql) || a.raw_log.to_lowercase().contains(&ql) || a.src_ip.as_deref().map(|ip| ip.contains(&ql)).unwrap_or(false));
    }
    Json(alerts).into_response()
}

#[derive(Deserialize)]
pub struct TriagePayload { pub status: Option<AlertStatus>, pub assignee: Option<String>, pub analyst_notes: Option<String> }

pub async fn triage_alert_handler(State(state): State<AppState>, Path(id): Path<i64>, Json(payload): Json<TriagePayload>) -> impl IntoResponse {
    match alerts_repo::update_alert_triage(&state.db, id, payload.status, payload.assignee, payload.analyst_notes) {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true, "id": id }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

pub async fn list_incidents_handler(State(state): State<AppState>) -> impl IntoResponse {
    match incidents_repo::list_incidents(&state.db) { Ok(incs) => Json(incs).into_response(), Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response() }
}

pub async fn list_rules_handler(State(state): State<AppState>) -> impl IntoResponse {
    let rules = state.rules.read().await;
    let defs: Vec<RuleDefinition> = rules.iter().map(|r| r.def.clone()).collect();
    Json(defs)
}

pub async fn add_rule_handler(State(state): State<AppState>, Json(def): Json<RuleDefinition>) -> impl IntoResponse {
    let compiled = match CompiledRule::compile(def) { Ok(c) => c, Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response() };
    let mut rules = state.rules.write().await;
    rules.retain(|r| r.def.id != compiled.def.id);
    rules.push(compiled);
    (StatusCode::CREATED, Json(json!({ "ok": true }))).into_response()
}

pub async fn reload_rules_handler(State(state): State<AppState>) -> impl IntoResponse {
    match load_rules_dir(&state.rules_dir) {
        Ok(fresh) => { let count = fresh.len(); *state.rules.write().await = fresh; (StatusCode::OK, Json(json!({ "ok": true, "rules_loaded": count }))).into_response() }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct RegexTestPayload { pub pattern: String, pub sample_logs: Vec<String> }

#[derive(Serialize)]
pub struct RegexMatchResult { pub line: String, pub matched: bool, pub captures: HashMap<String, String> }

pub async fn test_rule_regex_handler(Json(payload): Json<RegexTestPayload>) -> impl IntoResponse {
    let re = match Regex::new(&payload.pattern) { Ok(r) => r, Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response() };
    let names: Vec<String> = re.capture_names().flatten().map(String::from).collect();
    let results: Vec<RegexMatchResult> = payload.sample_logs.into_iter().map(|line| {
        let mut captures = HashMap::new();
        let matched = if let Some(caps) = re.captures(&line) {
            for name in &names { if let Some(m) = caps.name(name) { captures.insert(name.clone(), m.as_str().to_string()); } }
            true
        } else { false };
        RegexMatchResult { line, matched, captures }
    }).collect();
    Json(results).into_response()
}

pub async fn simulate_handler(State(state): State<AppState>) -> impl IntoResponse {
    let tx = state.raw_tx.clone();
    let metrics = state.metrics.clone();
    tokio::spawn(async move { run_attack_simulation(tx, metrics, 250).await; });
    (StatusCode::ACCEPTED, Json(json!({ "ok": true, "message": "Simulation started" })))
}

pub async fn export_markdown_handler(State(state): State<AppState>) -> impl IntoResponse {
    let alerts = alerts_repo::list_recent_alerts(&state.db, 500).unwrap_or_default();
    let incidents = incidents_repo::list_incidents(&state.db).unwrap_or_default();
    let md = markdown::render_markdown_report(&alerts, &incidents);
    ([(header::CONTENT_TYPE, "text/markdown; charset=utf-8"), (header::CONTENT_DISPOSITION, "attachment; filename=\"incident_report.md\"")], md)
}

pub async fn export_csv_handler(State(state): State<AppState>) -> impl IntoResponse {
    let alerts = alerts_repo::list_recent_alerts(&state.db, 1000).unwrap_or_default();
    let csv = csv_export::render_csv_report(&alerts);
    ([(header::CONTENT_TYPE, "text/csv; charset=utf-8"), (header::CONTENT_DISPOSITION, "attachment; filename=\"alerts_export.csv\"")], csv)
}

#[allow(dead_code)]
fn _unused_sev(_s: Severity, _v: Value) {}
