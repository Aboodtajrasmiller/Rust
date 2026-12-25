use crate::error::Result;
use crate::models::{AuditEntry, IncidentCase, SecurityAlert, Severity};
use crate::storage::{alerts_repo, audit_repo, events_repo, incidents_repo, quarantine_repo, Database};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreTechniqueSummary {
    pub technique_id: String,
    pub tactic: String,
    pub rule_ids: Vec<String>,
    pub hit_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchedIocSummary {
    pub src_ip: String,
    pub ip_scope: Option<String>,
    pub ioc_label: Option<String>,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentTimelineEntry {
    pub timestamp: DateTime<Utc>,
    pub alert_id: Option<i64>,
    pub event_id: String,
    pub agent_id: Option<String>,
    pub host: Option<String>,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub risk_score: u8,
    pub mitre_id: String,
    pub mitre_tactic: String,
    pub src_ip: Option<String>,
    pub raw_log: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncidentExecutiveReport {
    pub generated_at: DateTime<Utc>,
    pub incident: IncidentCase,
    pub affected_agents: Vec<String>,
    pub mitre_techniques: Vec<MitreTechniqueSummary>,
    pub matched_iocs: Vec<MatchedIocSummary>,
    pub timeline: Vec<IncidentTimelineEntry>,
    pub playbook_actions: Vec<AuditEntry>,
}

pub fn build_incident_executive_report(
    db: &Database,
    incident_id: &str,
) -> Result<Option<IncidentExecutiveReport>> {
    let Some(incident) = incidents_repo::get_incident_by_id(db, incident_id)? else {
        return Ok(None);
    };
    let alerts = alerts_repo::list_alerts_for_incident(db, incident_id)?;

    let mut agents_set: BTreeSet<String> = BTreeSet::new();
    let mut mitre_map: BTreeMap<(String, String), (BTreeSet<String>, usize)> = BTreeMap::new();
    let mut ioc_map: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    let mut timeline = Vec::with_capacity(alerts.len());

    for alert in &alerts {
        let ev_opt = events_repo::get_event_by_id(db, &alert.event_id)?;
        let agent_id = ev_opt
            .as_ref()
            .and_then(|e| e.agent_id.clone());
        let host = ev_opt.as_ref().map(|e| e.host.clone());

        if let Some(ref aid) = agent_id {
            agents_set.insert(aid.clone());
        } else if let Some(ref h) = host {
            if !h.trim().is_empty() {
                agents_set.insert(h.clone());
            }
        } else if !alert.source_name.trim().is_empty() {
            agents_set.insert(alert.source_name.clone());
        }

        let entry = mitre_map
            .entry((alert.mitre_id.clone(), alert.mitre_tactic.clone()))
            .or_insert_with(|| (BTreeSet::new(), 0));
        entry.0.insert(alert.rule_id.clone());
        entry.1 += 1;

        if let Some(ref ip) = alert.src_ip {
            let slot = ioc_map
                .entry(ip.clone())
                .or_insert_with(|| (alert.ip_scope.clone(), alert.ioc_label.clone()));
            if slot.1.is_none() && alert.ioc_label.is_some() {
                slot.1 = alert.ioc_label.clone();
            }
        }

        timeline.push(IncidentTimelineEntry {
            timestamp: alert.timestamp,
            alert_id: alert.id,
            event_id: alert.event_id.clone(),
            agent_id,
            host,
            rule_id: alert.rule_id.clone(),
            rule_name: alert.rule_name.clone(),
            severity: alert.severity,
            risk_score: alert.risk_score,
            mitre_id: alert.mitre_id.clone(),
            mitre_tactic: alert.mitre_tactic.clone(),
            src_ip: alert.src_ip.clone(),
            raw_log: alert.raw_log.clone(),
        });
    }

    if let Some(ref primary_ip) = incident.primary_actor_ip {
        ioc_map.entry(primary_ip.clone()).or_insert((None, None));
    }

    let mitre_techniques = mitre_map
        .into_iter()
        .map(|((technique_id, tactic), (rule_ids, hit_count))| MitreTechniqueSummary {
            technique_id,
            tactic,
            rule_ids: rule_ids.into_iter().collect(),
            hit_count,
        })
        .collect();

    let mut matched_iocs = Vec::with_capacity(ioc_map.len());
    for (src_ip, (ip_scope, ioc_label)) in ioc_map {
        let quarantined = quarantine_repo::is_quarantined(db, &src_ip).unwrap_or(false);
        matched_iocs.push(MatchedIocSummary {
            src_ip,
            ip_scope,
            ioc_label,
            quarantined,
        });
    }

    let alert_targets: BTreeSet<String> = alerts
        .iter()
        .filter_map(|a| a.id.map(|id| format!("alert:{}", id)))
        .collect();
    let playbook_actions = audit_repo::list_audit_entries(db, 200)?
        .into_iter()
        .filter(|entry| {
            let is_playbook_or_quarantine = entry.action.starts_with("PLAYBOOK_")
                || entry.action == "QUARANTINE_IP"
                || entry.action == "UNQUARANTINE_IP";
            if !is_playbook_or_quarantine {
                return false;
            }
            if entry.target_id == incident.id || alert_targets.contains(&entry.target_id) {
                return true;
            }
            if let Some(ref ip) = incident.primary_actor_ip {
                if entry.target_id == *ip {
                    return true;
                }
            }
            entry
                .details_json
                .as_ref()
                .and_then(|v| v.get("incident_id"))
                .and_then(|v| v.as_str())
                .is_some_and(|id| id == incident.id)
        })
        .collect();

    Ok(Some(IncidentExecutiveReport {
        generated_at: Utc::now(),
        incident,
        affected_agents: agents_set.into_iter().collect(),
        mitre_techniques,
        matched_iocs,
        timeline,
        playbook_actions,
    }))
}

pub fn render_incident_report_markdown(report: &IncidentExecutiveReport) -> String {
    let inc = &report.incident;
    let mut md = String::new();
    md.push_str(&format!(
        "# Rust Sentinel Executive Incident Report — `{}`\n\n",
        inc.id
    ));
    md.push_str(&format!(
        "**Generated:** {}\n\n## 1. Incident Overview\n\n",
        report.generated_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    md.push_str(&format!(
        "- **Title:** {}\n- **Severity:** **{}** (Risk Score: {}/100)\n- **Status:** {}\n- **Primary Actor IP:** `{}`\n- **Primary User:** `{}`\n- **Affected Agents / Nodes:** {}\n- **Correlated Alerts:** {}\n- **Window:** {} → {}\n",
        inc.title,
        inc.severity,
        inc.risk_score,
        inc.status,
        inc.primary_actor_ip.as_deref().unwrap_or("N/A"),
        inc.primary_user.as_deref().unwrap_or("N/A"),
        if report.affected_agents.is_empty() {
            "N/A".to_string()
        } else {
            report.affected_agents.join(", ")
        },
        inc.alert_count,
        inc.first_seen.format("%Y-%m-%d %H:%M:%S UTC"),
        inc.last_seen.format("%Y-%m-%d %H:%M:%S UTC"),
    ));
    if let Some(ref summary) = inc.summary {
        md.push_str(&format!("- **Summary:** {}\n", summary));
    }
    md.push('\n');

    md.push_str("## 2. MITRE ATT&CK Techniques\n\n");
    if report.mitre_techniques.is_empty() {
        md.push_str("_No MITRE ATT&CK techniques recorded._\n\n");
    } else {
        md.push_str("| Technique | Tactic | Rules | Hits |\n|---|---|---|---|\n");
        for tech in &report.mitre_techniques {
            md.push_str(&format!(
                "| `{}` | {} | `{}` | {} |\n",
                tech.technique_id,
                tech.tactic,
                tech.rule_ids.join(", "),
                tech.hit_count
            ));
        }
        md.push('\n');
    }

    md.push_str("## 3. Matched Indicators of Compromise (IOCs)\n\n");
    if report.matched_iocs.is_empty() {
        md.push_str("_No external IP indicators observed._\n\n");
    } else {
        md.push_str("| Source IP | Scope | Threat Intel Label | Quarantined |\n|---|---|---|---|\n");
        for ioc in &report.matched_iocs {
            md.push_str(&format!(
                "| `{}` | {} | {} | {} |\n",
                ioc.src_ip,
                ioc.ip_scope.as_deref().unwrap_or("N/A"),
                ioc.ioc_label.as_deref().unwrap_or("None"),
                if ioc.quarantined { "YES" } else { "NO" }
            ));
        }
        md.push('\n');
    }

    md.push_str("## 4. Correlated Event Timeline\n\n");
    if report.timeline.is_empty() {
        md.push_str("_No correlated alerts attached to this incident._\n\n");
    } else {
        for item in &report.timeline {
            let node = item
                .agent_id
                .as_deref()
                .or(item.host.as_deref())
                .unwrap_or("local");
            md.push_str(&format!(
                "- **{}** | `[{}]` **{}** (`{}` / `{}`) | Agent: `{}` | Src: `{}`\n  - Evidence: `{}`\n",
                item.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
                item.severity,
                item.rule_name,
                item.rule_id,
                item.mitre_id,
                node,
                item.src_ip.as_deref().unwrap_or("local"),
                item.raw_log
            ));
        }
        md.push('\n');
    }

    md.push_str("## 5. Playbook & Containment Audit Trail\n\n");
    if report.playbook_actions.is_empty() {
        md.push_str("_No automated playbook or quarantine actions recorded for this incident._\n");
    } else {
        for entry in &report.playbook_actions {
            let details = entry
                .details_json
                .as_ref()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "{}".to_string());
            md.push_str(&format!(
                "- **{}** | `{}` by `{}` on `{}` — `{}`\n",
                entry.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
                entry.action,
                entry.actor,
                entry.target_id,
                details
            ));
        }
    }

    md
}

pub fn render_markdown_report(alerts: &[SecurityAlert], incidents: &[IncidentCase]) -> String {
    let mut md = String::new();
    let now = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let count_sev = |target: Severity| alerts.iter().filter(|a| a.severity == target).count();
    md.push_str("# Rust Sentinel Enterprise — Security Incident Report\n\n");
    md.push_str(&format!("**Generated:** {}\n\n## 1. Executive Summary\n\n", now));
    md.push_str(&format!(
        "- **Total Alerts:** {}\n- **Correlated Incidents:** {}\n- **Severity Breakdown:** Critical: {} | High: {} | Medium: {} | Low: {}\n\n",
        alerts.len(),
        incidents.len(),
        count_sev(Severity::Critical),
        count_sev(Severity::High),
        count_sev(Severity::Medium),
        count_sev(Severity::Low)
    ));
    md.push_str("## 2. Correlated Multi-Stage Incidents\n\n");
    if incidents.is_empty() {
        md.push_str("_No multi-stage kill-chain incidents detected._\n\n");
    } else {
        md.push_str("| Incident ID | Severity | Risk Score | Actor IP | Tactics | Alerts |\n|---|---|---|---|---|---|\n");
        for inc in incidents {
            md.push_str(&format!(
                "| `{}` | **{}** | {}/100 | `{}` | {} | {} |\n",
                inc.id,
                inc.severity,
                inc.risk_score,
                inc.primary_actor_ip.as_deref().unwrap_or("N/A"),
                inc.tactics.join(" -> "),
                inc.alert_count
            ));
        }
        md.push('\n');
    }
    md.push_str("## 3. Alert Timeline (Most Recent)\n\n");
    for alert in alerts.iter().take(100) {
        md.push_str(&format!(
            "### [{}] {} — {} (`{}`)\n- **Timestamp:** {}\n- **MITRE ATT&CK:** {} ({})\n- **Source IP:** `{}` ({})\n- **Status:** {}\n",
            alert.severity,
            alert.id.unwrap_or(0),
            alert.rule_name,
            alert.rule_id,
            alert.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            alert.mitre_id,
            alert.mitre_tactic,
            alert.src_ip.as_deref().unwrap_or("local"),
            alert.ip_scope.as_deref().unwrap_or("N/A"),
            alert.status
        ));
        if let Some(ref notes) = alert.analyst_notes {
            md.push_str(&format!("- **Analyst Notes:** {}\n", notes));
        }
        md.push_str(&format!("- **Raw Evidence:** `{}`\n\n", alert.raw_log));
    }
    md
}
