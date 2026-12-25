use crate::api::{rest, ws, AppState};
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post},
    Json, Router,
};
use serde_json::json;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::info;

/// Constant-time byte comparison to avoid timing side-channels when checking API tokens.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    let max_len = a.len().max(b.len());
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= (ba ^ bb) as usize;
    }
    diff == 0
}

fn extract_token(req: &Request) -> Option<String> {
    if let Some(auth) = req.headers().get(header::AUTHORIZATION) {
        if let Ok(s) = auth.to_str() {
            if let Some(tok) = s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")) {
                return Some(tok.trim().to_string());
            }
        }
    }
    if let Some(key) = req.headers().get("x-api-key") {
        if let Ok(s) = key.to_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(query) = req.uri().query() {
        for pair in query.split('&') {
            if let Some(val) = pair.strip_prefix("token=") {
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

async fn api_auth_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    let expected = state.api_token.trim();
    if expected.is_empty() || path == "/" || path == "/api/health" {
        return next.run(req).await;
    }
    if let Some(provided) = extract_token(&req) {
        if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            return next.run(req).await;
        }
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "Unauthorized: valid Bearer token or X-API-Key required" })),
    )
        .into_response()
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    resp
}

pub fn build_router(state: AppState) -> Router {
    let cors = if state.cors_allowed_origins.is_empty() {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods(Any)
            .allow_headers(Any)
    } else {
        let origins: Vec<HeaderValue> = state
            .cors_allowed_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        if origins.is_empty() {
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods(Any)
                .allow_headers(Any)
        } else {
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods(Any)
                .allow_headers(Any)
        }
    };

    Router::new()
        .route("/", get(rest::serve_portal))
        .route("/api/health", get(rest::health_handler))
        .route("/api/stats", get(rest::stats_handler))
        .route("/api/collectors", get(rest::list_collectors_handler))
        .route("/api/events", get(rest::search_events_handler))
        .route("/api/events/:id", get(rest::get_event_handler))
        .route("/api/alerts", get(rest::list_alerts_handler))
        .route("/api/alerts/:id", patch(rest::triage_alert_handler))
        .route("/api/incidents", get(rest::list_incidents_handler))
        .route(
            "/api/incidents/:id",
            get(rest::get_incident_handler).patch(rest::update_incident_handler),
        )
        .route("/api/audit", get(rest::list_audit_handler))
        .route(
            "/api/rules",
            get(rest::list_rules_handler).post(rest::add_rule_handler),
        )
        .route("/api/rules/reload", post(rest::reload_rules_handler))
        .route("/api/rules/test", post(rest::test_rule_regex_handler))
        .route("/api/simulate", post(rest::simulate_handler))
        .route("/api/ingest", post(rest::ingest_event_handler))
        .route(
            "/api/v1/ingest/batch",
            post(rest::ingest_batch_handler).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route("/api/v1/agents/heartbeat", post(rest::agent_heartbeat_handler))
        .route("/api/v1/agents", get(rest::list_agents_handler))
        .route("/api/v1/playbooks", get(rest::list_playbooks_handler))
        .route(
            "/api/v1/playbooks/mode",
            post(rest::set_playbook_mode_handler),
        )
        .route("/api/v1/quarantine", post(rest::add_quarantine_handler))
        .route(
            "/api/v1/quarantine/:ip",
            delete(rest::remove_quarantine_handler),
        )
        .route(
            "/api/v1/incidents/:id/report",
            get(rest::incident_report_handler),
        )
        .route("/api/export/markdown", get(rest::export_markdown_handler))
        .route("/api/export/csv", get(rest::export_csv_handler))
        .route("/ws/live", get(ws::ws_live_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            api_auth_middleware,
        ))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(cors)
        .with_state(state)
}

pub async fn run_api_server(state: AppState, bind_addr: &str) -> anyhow::Result<()> {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!(url = %format!("http://{}", bind_addr), "Rust Sentinel Web SOC Portal listening");
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::constant_time_eq;

    #[test]
    fn constant_time_eq_checks_exact_match() {
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret-123", b"secret-12"));
        assert!(constant_time_eq(b"", b""));
    }
}
