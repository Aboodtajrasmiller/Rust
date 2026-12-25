use crate::models::{SecurityAlert, Severity};
use crate::reporter::webhook::WebhookDispatcher;
use crate::storage::{audit_repo, incidents_repo, quarantine_repo, Database};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlaybookAction {
    QuarantineIp,
    Webhook,
    TagIncident,
}

impl PlaybookAction {
    pub fn as_str(self) -> &'static str {
        match self {
            PlaybookAction::QuarantineIp => "quarantine_ip",
            PlaybookAction::Webhook => "webhook",
            PlaybookAction::TagIncident => "tag_incident",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookDefinition {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub match_severity: Option<Severity>,
    #[serde(default)]
    pub match_rule_ids: Vec<String>,
    #[serde(default)]
    pub match_mitre_tactics: Vec<String>,
    #[serde(default)]
    pub actions: Vec<PlaybookAction>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookView {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub description: Option<String>,
    pub match_severity: Option<Severity>,
    pub match_rule_ids: Vec<String>,
    pub match_mitre_tactics: Vec<String>,
    pub actions: Vec<PlaybookAction>,
    pub runs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlaybookExecutionRecord {
    pub playbook_id: String,
    pub playbook_name: String,
    pub dry_run: bool,
    pub actions: Vec<String>,
    pub target_ip: Option<String>,
    pub incident_id: Option<String>,
}

#[derive(Clone)]
pub struct PlaybookEngine {
    enabled: bool,
    playbooks: Arc<Vec<PlaybookDefinition>>,
    dry_run: Arc<AtomicBool>,
    run_counts: Arc<Mutex<HashMap<String, u64>>>,
}

impl PlaybookEngine {
    pub fn load_from_file<P: AsRef<Path>>(path: P, enabled: bool, dry_run: bool) -> Self {
        let defs = match fs::read_to_string(path.as_ref()) {
            Ok(content) => match serde_json::from_str::<Vec<PlaybookDefinition>>(&content) {
                Ok(parsed) => {
                    info!(
                        count = parsed.len(),
                        dry_run,
                        path = %path.as_ref().display(),
                        "Loaded response playbooks"
                    );
                    parsed
                }
                Err(e) => {
                    warn!(
                        error = %e,
                        path = %path.as_ref().display(),
                        "Failed to parse playbooks JSON; starting with empty playbook set"
                    );
                    Vec::new()
                }
            },
            Err(e) => {
                warn!(
                    error = %e,
                    path = %path.as_ref().display(),
                    "Playbooks file unavailable; starting with empty playbook set"
                );
                Vec::new()
            }
        };
        Self::from_definitions(defs, enabled, dry_run)
    }

    pub fn from_definitions(defs: Vec<PlaybookDefinition>, enabled: bool, dry_run: bool) -> Self {
        Self {
            enabled,
            playbooks: Arc::new(defs),
            dry_run: Arc::new(AtomicBool::new(dry_run)),
            run_counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_dry_run(&self) -> bool {
        self.dry_run.load(Ordering::Relaxed)
    }

    pub fn set_dry_run(&self, value: bool) {
        self.dry_run.store(value, Ordering::Relaxed);
    }

    pub fn list_views(&self) -> Vec<PlaybookView> {
        let counts = self.run_counts.lock().expect("playbook counts poisoned");
        self.playbooks
            .iter()
            .map(|pb| PlaybookView {
                id: pb.id.clone(),
                name: pb.name.clone(),
                enabled: pb.enabled,
                description: pb.description.clone(),
                match_severity: pb.match_severity,
                match_rule_ids: pb.match_rule_ids.clone(),
                match_mitre_tactics: pb.match_mitre_tactics.clone(),
                actions: pb.actions.clone(),
                runs: *counts.get(&pb.id).unwrap_or(&0),
            })
            .collect()
    }

    pub fn matches_alert(pb: &PlaybookDefinition, alert: &SecurityAlert) -> bool {
        if !pb.enabled {
            return false;
        }
        let sev_hit = pb
            .match_severity
            .is_some_and(|min_sev| alert.severity >= min_sev);
        let rule_hit = pb.match_rule_ids.iter().any(|rid| {
            rid.eq_ignore_ascii_case(&alert.rule_id)
                || alert
                    .rule_id
                    .to_ascii_uppercase()
                    .starts_with(&rid.to_ascii_uppercase())
        });
        let tactic_hit = pb
            .match_mitre_tactics
            .iter()
            .any(|t| t.eq_ignore_ascii_case(&alert.mitre_tactic));
        sev_hit || rule_hit || tactic_hit
    }

    pub fn evaluate_alert(
        &self,
        alert: &SecurityAlert,
        db: &Database,
        webhook: Option<&WebhookDispatcher>,
    ) -> Vec<PlaybookExecutionRecord> {
        if !self.enabled {
            return Vec::new();
        }
        let dry_run = self.is_dry_run();
        let mut records = Vec::new();

        for pb in self.playbooks.iter() {
            if !Self::matches_alert(pb, alert) {
                continue;
            }
            {
                let mut counts = self.run_counts.lock().expect("playbook counts poisoned");
                *counts.entry(pb.id.clone()).or_insert(0) += 1;
            }

            let mut executed_actions = Vec::new();
            for action in &pb.actions {
                executed_actions.push(action.as_str().to_string());
                if dry_run {
                    continue;
                }
                match action {
                    PlaybookAction::QuarantineIp => {
                        if let Some(ref ip) = alert.src_ip {
                            let reason = format!(
                                "Playbook {} triggered by {} ({})",
                                pb.id, alert.rule_id, alert.rule_name
                            );
                            let actor = format!("playbook:{}", pb.id);
                            if let Err(e) =
                                quarantine_repo::upsert_quarantine(db, ip, &reason, &actor)
                            {
                                warn!(error = %e, ip = %ip, playbook = %pb.id, "Playbook quarantine failed");
                            }
                        }
                    }
                    PlaybookAction::Webhook => {
                        if let Some(wh) = webhook {
                            wh.spawn_send(alert.clone());
                        }
                    }
                    PlaybookAction::TagIncident => {
                        if let Some(ref inc_id) = alert.incident_id {
                            if let Ok(Some(inc)) = incidents_repo::get_incident_by_id(db, inc_id) {
                                let tag = format!("[Playbook {}]", pb.id);
                                let current = inc.summary.unwrap_or_default();
                                if !current.contains(&tag) {
                                    let updated_summary = if current.trim().is_empty() {
                                        format!("{} Automated escalation applied.", tag)
                                    } else {
                                        format!("{} {}", current.trim(), tag)
                                    };
                                    let _ = incidents_repo::update_incident(
                                        db,
                                        inc_id,
                                        None,
                                        Some(updated_summary),
                                    );
                                }
                            }
                        }
                    }
                }
            }

            let target_id = alert
                .incident_id
                .clone()
                .or_else(|| alert.id.map(|id| format!("alert:{}", id)))
                .unwrap_or_else(|| alert.rule_id.clone());
            let audit_action = if dry_run {
                "PLAYBOOK_DRY_RUN"
            } else {
                "PLAYBOOK_EXECUTED"
            };
            let _ = audit_repo::record_audit(
                db,
                "playbook-engine",
                audit_action,
                &target_id,
                Some(json!({
                    "playbook_id": pb.id,
                    "playbook_name": pb.name,
                    "dry_run": dry_run,
                    "actions": executed_actions,
                    "alert_id": alert.id,
                    "rule_id": alert.rule_id,
                    "src_ip": alert.src_ip,
                    "incident_id": alert.incident_id,
                })),
            );

            records.push(PlaybookExecutionRecord {
                playbook_id: pb.id.clone(),
                playbook_name: pb.name.clone(),
                dry_run,
                actions: executed_actions,
                target_ip: alert.src_ip.clone(),
                incident_id: alert.incident_id.clone(),
            });
        }

        records
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{AlertStatus, SecurityAlert, Severity};
    use crate::storage::{audit_repo, quarantine_repo, Database};
    use chrono::Utc;
    use uuid::Uuid;

    fn sample_critical_alert() -> SecurityAlert {
        let now = Utc::now();
        SecurityAlert {
            id: Some(42),
            uuid: Uuid::new_v4().to_string(),
            event_id: "ev-42".into(),
            timestamp: now,
            rule_id: "PRIV-002".into(),
            rule_name: "Sudoers PrivEsc Attempt".into(),
            severity: Severity::Critical,
            base_severity: Severity::Critical,
            risk_score: 96,
            mitre_tactic: "Privilege Escalation".into(),
            mitre_id: "T1548.003".into(),
            src_ip: Some("185.220.101.45".into()),
            ip_scope: Some("PUBLIC_WAN".into()),
            ioc_label: Some("Tor Exit Node".into()),
            user: Some("root".into()),
            source_name: "systemd-journald".into(),
            hit_count: 1,
            incident_id: Some("INC-20261225-0001".into()),
            status: AlertStatus::New,
            assignee: None,
            analyst_notes: None,
            raw_log: "chmod 777 /etc/shadow".into(),
            updated_at: now,
        }
    }

    #[test]
    fn default_playbooks_json_loads_and_respects_dry_run_vs_live() {
        let db = Database::open_in_memory().unwrap();
        let engine = PlaybookEngine::load_from_file("./playbooks/default_playbooks.json", true, true);
        assert!(engine.is_dry_run());
        assert!(engine.list_views().len() >= 3);

        let alert = sample_critical_alert();
        let dry_runs = engine.evaluate_alert(&alert, &db, None);
        assert!(!dry_runs.is_empty());
        assert!(dry_runs.iter().all(|r| r.dry_run));
        assert!(!quarantine_repo::is_quarantined(&db, "185.220.101.45").unwrap());

        let audits = audit_repo::list_audit_entries(&db, 20).unwrap();
        assert!(audits.iter().any(|a| a.action == "PLAYBOOK_DRY_RUN"));

        engine.set_dry_run(false);
        let live_runs = engine.evaluate_alert(&alert, &db, None);
        assert!(!live_runs.is_empty());
        assert!(live_runs.iter().all(|r| !r.dry_run));
        assert!(quarantine_repo::is_quarantined(&db, "185.220.101.45").unwrap());

        let audits_after = audit_repo::list_audit_entries(&db, 20).unwrap();
        assert!(audits_after.iter().any(|a| a.action == "PLAYBOOK_EXECUTED"));
    }
}
