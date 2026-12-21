use crate::api::{rest, ws, AppState};
use axum::{
    http::HeaderValue,
    routing::{get, patch, post},
    Router,
};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::info;

pub async fn run_api_server(state: AppState, bind_addr: &str) -> anyhow::Result<()> {
    let cors = if state.cors_allowed_origins.is_empty() {
        CorsLayer::new().allow_origin(Any).allow_methods(Any).allow_headers(Any)
    } else {
        let origins: Vec<HeaderValue> = state
            .cors_allowed_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        if origins.is_empty() {
            CorsLayer::new().allow_origin(Any).allow_methods(Any).allow_headers(Any)
        } else {
            CorsLayer::new()
                .allow_origin(AllowOrigin::list(origins))
                .allow_methods(Any)
                .allow_headers(Any)
        }
    };

    let app = Router::new()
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
        .route("/api/rules", get(rest::list_rules_handler).post(rest::add_rule_handler))
        .route("/api/rules/reload", post(rest::reload_rules_handler))
        .route("/api/rules/test", post(rest::test_rule_regex_handler))
        .route("/api/simulate", post(rest::simulate_handler))
        .route("/api/export/markdown", get(rest::export_markdown_handler))
        .route("/api/export/csv", get(rest::export_csv_handler))
        .route("/ws/live", get(ws::ws_live_handler))
        .layer(cors)
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!(url = %format!("http://{}", bind_addr), "Rust Sentinel Web SOC Portal listening");
    axum::serve(listener, app).await?;
    Ok(())
}
