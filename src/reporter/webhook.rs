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

#[cfg(test)]
mod tests {
    use super::WebhookDispatcher;
    use crate::models::{AlertStatus, SecurityAlert, Severity};
    use chrono::Utc;
    use uuid::Uuid;

    #[test]
    fn webhook_filters_severity_and_formats_payloads() {
        let now = Utc::now();
        let alert = SecurityAlert {
            id: Some(7),
            uuid: Uuid::new_v4().to_string(),
            event_id: "ev-7".into(),
            timestamp: now,
            rule_id: "SSH-001".into(),
            rule_name: "SSH Brute Force".into(),
            severity: Severity::High,
            base_severity: Severity::High,
            risk_score: 80,
            mitre_tactic: "Credential Access".into(),
            mitre_id: "T1110".into(),
            src_ip: Some("203.0.113.99".into()),
            ip_scope: Some("PUBLIC_WAN".into()),
            ioc_label: None,
            user: Some("root".into()),
            source_name: "syslog-udp".into(),
            hit_count: 5,
            incident_id: None,
            status: AlertStatus::New,
            assignee: None,
            analyst_notes: None,
            raw_log: "Failed password for root".into(),
            updated_at: now,
        };
        assert!(WebhookDispatcher::from_config("", "HIGH").is_none());
        let discord =
            WebhookDispatcher::from_config("https://discord.com/api/webhooks/1/a", "HIGH").unwrap();
        assert!(discord.should_send(Severity::High));
        assert!(discord.should_send(Severity::Critical));
        assert!(!discord.should_send(Severity::Medium));
        assert!(discord.build_payload(&alert).get("embeds").is_some());

        let slack =
            WebhookDispatcher::from_config("https://hooks.slack.com/services/a/b/c", "LOW")
                .unwrap();
        assert!(slack.build_payload(&alert).get("text").is_some());

        let generic = WebhookDispatcher::from_config("https://example.com/hook", "LOW").unwrap();
        assert!(generic.build_payload(&alert).get("alert").is_some());
    }
}
