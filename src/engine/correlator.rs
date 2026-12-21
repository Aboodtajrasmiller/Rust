use crate::models::{IncidentCase, IncidentStatus, Severity};
use chrono::{DateTime, Utc};
use std::collections::{HashMap, HashSet};

#[derive(Debug)]
struct ActorTimeline {
    incident_id: Option<String>,
    tactics: HashSet<String>,
    alert_count: u32,
    max_severity: Severity,
    first_seen: DateTime<Utc>,
    last_seen: DateTime<Utc>,
    user: Option<String>,
}

#[derive(Debug)]
pub struct KillChainCorrelator {
    timelines: HashMap<String, ActorTimeline>,
    ttl_secs: i64,
    seq: u64,
}

impl KillChainCorrelator {
    #[allow(dead_code)]
    pub fn new(ttl_secs: i64) -> Self {
        Self::with_initial_seq(ttl_secs, 1)
    }

    pub fn with_initial_seq(ttl_secs: i64, initial_seq: u64) -> Self {
        Self {
            timelines: HashMap::new(),
            ttl_secs,
            seq: initial_seq.max(1),
        }
    }
    pub fn correlate(&mut self, actor_ip: &str, user: Option<&str>, tactic: &str, severity: Severity, now: DateTime<Utc>) -> Option<IncidentCase> {
        let entry = self.timelines.entry(actor_ip.to_string()).or_insert_with(|| ActorTimeline {
            incident_id: None, tactics: HashSet::new(), alert_count: 0, max_severity: severity, first_seen: now, last_seen: now, user: user.map(String::from),
        });
        if (now - entry.last_seen).num_seconds() > self.ttl_secs {
            entry.incident_id = None; entry.tactics.clear(); entry.alert_count = 0; entry.max_severity = severity; entry.first_seen = now;
        }
        entry.tactics.insert(tactic.to_string());
        entry.alert_count += 1;
        entry.last_seen = now;
        entry.max_severity = entry.max_severity.max(severity);
        if entry.user.is_none() { entry.user = user.map(String::from); }
        if entry.tactics.len() < 2 { return None; }

        let inc_id = entry.incident_id.get_or_insert_with(|| {
            let id = format!("INC-{}-{:04}", now.format("%Y%m%d"), self.seq);
            self.seq += 1;
            id
        });
        let elevated_sev = entry.max_severity.elevate();
        let risk_score = (elevated_sev.base_score() as usize + entry.tactics.len() * 5).min(100) as u8;
        let mut tactics: Vec<String> = entry.tactics.iter().cloned().collect();
        tactics.sort();

        Some(IncidentCase {
            id: inc_id.clone(),
            title: format!("Multi-Stage Attack from {}", actor_ip),
            severity: elevated_sev,
            risk_score,
            status: IncidentStatus::Open,
            primary_actor_ip: Some(actor_ip.to_string()),
            primary_user: entry.user.clone(),
            tactics,
            alert_count: entry.alert_count,
            first_seen: entry.first_seen,
            last_seen: entry.last_seen,
            summary: Some(format!("Correlated {} alerts across {} MITRE ATT&CK tactics within {}s window.", entry.alert_count, entry.tactics.len(), self.ttl_secs)),
            updated_at: now,
        })
    }
    pub fn gc(&mut self, now: DateTime<Utc>) {
        self.timelines.retain(|_, tl| (now - tl.last_seen).num_seconds() <= self.ttl_secs);
    }
}
