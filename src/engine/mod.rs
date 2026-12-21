pub mod correlator;
pub mod dedup;
pub mod rule_loader;
pub mod window;

use crate::config::EngineConfig;
use crate::engine::correlator::KillChainCorrelator;
use crate::engine::dedup::CooldownTracker;
use crate::engine::rule_loader::CompiledRule;
use crate::engine::window::SlidingWindowTracker;
use crate::intel::IocStore;
use crate::models::{AlertStatus, CanonicalEvent, IncidentCase, SecurityAlert};
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

pub struct DetectionEngine {
    rules: Arc<RwLock<Vec<CompiledRule>>>,
    intel: Arc<RwLock<IocStore>>,
    windows: SlidingWindowTracker,
    dedup: CooldownTracker,
    correlator: KillChainCorrelator,
    prior_hits: HashMap<(String, String), chrono::DateTime<chrono::Utc>>,
    prior_ttl_secs: i64,
}

impl DetectionEngine {
    #[allow(dead_code)]
    pub fn new(rules: Arc<RwLock<Vec<CompiledRule>>>, intel: Arc<RwLock<IocStore>>, cfg: &EngineConfig) -> Self {
        Self::new_with_incident_seq(rules, intel, cfg, 1)
    }

    pub fn new_with_incident_seq(
        rules: Arc<RwLock<Vec<CompiledRule>>>,
        intel: Arc<RwLock<IocStore>>,
        cfg: &EngineConfig,
        initial_incident_seq: u64,
    ) -> Self {
        Self {
            rules, intel,
            windows: SlidingWindowTracker::new(cfg.max_tracked_windows),
            dedup: CooldownTracker::new(),
            correlator: KillChainCorrelator::with_initial_seq(cfg.correlation_ttl_secs, initial_incident_seq),
            prior_hits: HashMap::new(),
            prior_ttl_secs: cfg.correlation_ttl_secs,
        }
    }

    pub async fn process_event(&mut self, event: &CanonicalEvent) -> (Vec<SecurityAlert>, Vec<IncidentCase>) {
        let now = Utc::now();
        let intel = self.intel.read().await;
        if let Some(ip) = event.src_ip.as_deref() {
            if intel.is_allowlisted(ip) { return (Vec::new(), Vec::new()); }
        }
        let ip_ctx = intel.enrich_event(event);
        drop(intel);

        let actor_key = event.src_ip.clone().or_else(|| event.user.clone()).unwrap_or_else(|| event.host.clone());
        let rules_guard = self.rules.read().await;
        let mut generated_alerts = Vec::new();
        let mut updated_incidents = Vec::new();

        for rule in rules_guard.iter() {
            if !rule.def.enabled { continue; }
            let matched = rule.regex.is_match(&event.raw_message)
                || event.http_path.as_deref().map(|p| rule.regex.is_match(p)).unwrap_or(false)
                || event.http_user_agent.as_deref().map(|ua| rule.regex.is_match(ua)).unwrap_or(false);
            if !matched { continue; }

            if let Some(ref req_id) = rule.def.requires_prior_rule {
                let key = (req_id.clone(), actor_key.clone());
                let valid = self.prior_hits.get(&key).map(|ts| (now - *ts).num_seconds() <= self.prior_ttl_secs).unwrap_or(false);
                if !valid { continue; }
            }

            let hit_count = self.windows.record_and_count(&rule.def.id, &actor_key, now, rule.def.window_secs);
            if hit_count < rule.def.threshold { continue; }
            if !self.dedup.should_fire(&rule.def.id, &actor_key, now, rule.def.cooldown_secs) { continue; }

            self.windows.reset(&rule.def.id, &actor_key);
            self.prior_hits.insert((rule.def.id.clone(), actor_key.clone()), now);

            let base_severity = rule.def.severity;
            let mut final_severity = base_severity;
            let mut risk_score = base_severity.base_score();
            if let Some(ref ctx) = ip_ctx {
                if ctx.ioc_label.is_some() {
                    final_severity = final_severity.elevate();
                    risk_score = risk_score.saturating_add(15).min(100);
                }
                if ctx.scope == "PUBLIC_WAN" {
                    risk_score = risk_score.saturating_add(5).min(100);
                }
            }

            let incident = self.correlator.correlate(&actor_key, event.user.as_deref(), &rule.def.mitre.tactic, final_severity, now);
            let incident_id = if let Some(ref inc) = incident {
                final_severity = final_severity.max(inc.severity);
                risk_score = risk_score.max(inc.risk_score);
                let inc_id = inc.id.clone();
                updated_incidents.push(inc.clone());
                Some(inc_id)
            } else { None };

            generated_alerts.push(SecurityAlert {
                id: None,
                uuid: Uuid::new_v4().to_string(),
                event_id: event.event_id.clone(),
                timestamp: event.timestamp,
                rule_id: rule.def.id.clone(),
                rule_name: rule.def.name.clone(),
                severity: final_severity,
                base_severity,
                risk_score,
                mitre_tactic: rule.def.mitre.tactic.clone(),
                mitre_id: rule.def.mitre.technique_id.clone(),
                src_ip: event.src_ip.clone(),
                ip_scope: ip_ctx.as_ref().map(|c| c.scope.clone()),
                ioc_label: ip_ctx.as_ref().and_then(|c| c.ioc_label.clone()),
                user: event.user.clone(),
                source_name: event.source_name.clone(),
                hit_count: hit_count as u32,
                incident_id,
                status: AlertStatus::New,
                assignee: None,
                analyst_notes: None,
                raw_log: event.raw_message.clone(),
                updated_at: now,
            });
        }
        (generated_alerts, updated_incidents)
    }

    pub fn run_gc(&mut self) {
        let now = Utc::now();
        self.windows.gc(now, 600);
        self.dedup.gc(now, 600);
        self.correlator.gc(now);
        self.prior_hits.retain(|_, ts| (now - *ts).num_seconds() <= self.prior_ttl_secs);
    }
}
