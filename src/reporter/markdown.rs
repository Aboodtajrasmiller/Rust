use crate::models::{IncidentCase, SecurityAlert, Severity};
use chrono::Utc;

pub fn render_markdown_report(alerts: &[SecurityAlert], incidents: &[IncidentCase]) -> String {
    let mut md = String::new();
    let now = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let count_sev = |target: Severity| alerts.iter().filter(|a| a.severity == target).count();
    md.push_str("# Rust Sentinel Enterprise — Security Incident Report\n\n");
    md.push_str(&format!("**Generated:** {}\n\n## 1. Executive Summary\n\n", now));
    md.push_str(&format!("- **Total Alerts:** {}\n- **Correlated Incidents:** {}\n- **Severity Breakdown:** Critical: {} | High: {} | Medium: {} | Low: {}\n\n",
        alerts.len(), incidents.len(), count_sev(Severity::Critical), count_sev(Severity::High), count_sev(Severity::Medium), count_sev(Severity::Low)));
    md.push_str("## 2. Correlated Multi-Stage Incidents\n\n");
    if incidents.is_empty() {
        md.push_str("_No multi-stage kill-chain incidents detected._\n\n");
    } else {
        md.push_str("| Incident ID | Severity | Risk Score | Actor IP | Tactics | Alerts |\n|---|---|---|---|---|---|\n");
        for inc in incidents {
            md.push_str(&format!("| `{}` | **{}** | {}/100 | `{}` | {} | {} |\n",
                inc.id, inc.severity, inc.risk_score, inc.primary_actor_ip.as_deref().unwrap_or("N/A"), inc.tactics.join(" -> "), inc.alert_count));
        }
        md.push('\n');
    }
    md.push_str("## 3. Alert Timeline (Most Recent)\n\n");
    for alert in alerts.iter().take(100) {
        md.push_str(&format!("### [{}] {} — {} (`{}`)\n- **Timestamp:** {}\n- **MITRE ATT&CK:** {} ({})\n- **Source IP:** `{}` ({})\n- **Status:** {}\n",
            alert.severity, alert.id.unwrap_or(0), alert.rule_name, alert.rule_id, alert.timestamp.format("%Y-%m-%d %H:%M:%S UTC"),
            alert.mitre_id, alert.mitre_tactic, alert.src_ip.as_deref().unwrap_or("local"), alert.ip_scope.as_deref().unwrap_or("N/A"), alert.status));
        if let Some(ref notes) = alert.analyst_notes { md.push_str(&format!("- **Analyst Notes:** {}\n", notes)); }
        md.push_str(&format!("- **Raw Evidence:** `{}`\n\n", alert.raw_log));
    }
    md
}
