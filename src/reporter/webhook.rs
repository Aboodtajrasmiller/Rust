use crate::models::{SecurityAlert, Severity};
use serde_json::json;
use std::time::Duration;
use tracing::{debug, warn};

#[derive(Clone)]
pub struct WebhookDispatcher {
    url: String,
    min_severity: Severity,
    client: reqwest::Client,
}

impl WebhookDispatcher {
    pub fn from_config(url: &str, min_severity_str: &str) -> Option<Self> {
        let trimmed = url.trim();
        if trimmed.is_empty() {
            return None;
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .ok()?;
        Some(Self {
            url: trimmed.to_string(),
            min_severity: Severity::from_db_str(min_severity_str),
            client,
        })
    }

    pub fn should_send(&self, severity: Severity) -> bool {
        severity >= self.min_severity
    }

    pub fn build_payload(&self, alert: &SecurityAlert) -> serde_json::Value {
        let summary = format!(
            "[{}] {} ({}) | src={} user={} rule={}",
            alert.severity,
            alert.rule_name,
            alert.mitre_id,
            alert.src_ip.as_deref().unwrap_or("n/a"),
            alert.user.as_deref().unwrap_or("n/a"),
            alert.rule_id
        );
        if self.url.contains("discord.com/api/webhooks")
            || self.url.contains("discordapp.com/api/webhooks")
        {
            json!({
                "content": summary,
                "embeds": [{
                    "title": format!("{} — {}", alert.severity, alert.rule_name),
                    "description": alert.raw_log,
                    "color": match alert.severity {
                        Severity::Critical => 0xE11D48u32,
                        Severity::High => 0xF97316u32,
                        Severity::Medium => 0xEAB308u32,
                        Severity::Low => 0x3B82F6u32,
                    },
                    "fields": [
                        { "name": "Rule ID", "value": alert.rule_id, "inline": true },
                        { "name": "MITRE", "value": format!("{} ({})", alert.mitre_tactic, alert.mitre_id), "inline": true },
                        { "name": "Risk", "value": alert.risk_score.to_string(), "inline": true },
                        { "name": "Source IP", "value": alert.src_ip.as_deref().unwrap_or("n/a"), "inline": true },
                        { "name": "User", "value": alert.user.as_deref().unwrap_or("n/a"), "inline": true },
                        { "name": "Incident", "value": alert.incident_id.as_deref().unwrap_or("none"), "inline": true }
                    ]
                }]
            })
        } else if self.url.contains("hooks.slack.com") {
            json!({ "text": summary })
        } else {
            json!({ "source": "rust-sentinel-enterprise", "summary": summary, "alert": alert })
        }
    }

    pub fn spawn_send(&self, alert: SecurityAlert) {
        if !self.should_send(alert.severity) {
            return;
        }
        let client = self.client.clone();
        let url = self.url.clone();
        let payload = self.build_payload(&alert);
        tokio::spawn(async move {
            match client.post(&url).json(&payload).send().await {
                Ok(resp) if resp.status().is_success() => {
                    debug!(status = %resp.status(), "Webhook alert delivered");
                }
                Ok(resp) => {
                    warn!(status = %resp.status(), "Webhook endpoint returned non-2xx");
                }
                Err(e) => {
                    warn!(error = %e, "Failed to deliver webhook alert");
                }
            }
        });
    }
}
