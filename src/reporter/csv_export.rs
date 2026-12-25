use crate::models::SecurityAlert;

/// Escapes CSV cell contents and neutralizes spreadsheet formula injection (=, +, -, @, \t, \r).
fn csv_escape(raw: &str) -> String {
    let trimmed = raw.replace(['\r', '\n'], " ");
    let safe = if let Some(first) = trimmed.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t') {
            format!("'{}", trimmed)
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    format!("\"{}\"", safe.replace('"', "\"\""))
}

pub fn render_csv_report(alerts: &[SecurityAlert]) -> String {
    let mut out = String::from(
        "id,timestamp,severity,risk_score,rule_id,rule_name,mitre_tactic,mitre_id,src_ip,ip_scope,ioc_label,user,hit_count,status,assignee,analyst_notes,incident_id,raw_log\n",
    );
    for a in alerts {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            a.id.unwrap_or(0),
            csv_escape(&a.timestamp.to_rfc3339()),
            a.severity,
            a.risk_score,
            csv_escape(&a.rule_id),
            csv_escape(&a.rule_name),
            csv_escape(&a.mitre_tactic),
            csv_escape(&a.mitre_id),
            csv_escape(a.src_ip.as_deref().unwrap_or("")),
            csv_escape(a.ip_scope.as_deref().unwrap_or("")),
            csv_escape(a.ioc_label.as_deref().unwrap_or("")),
            csv_escape(a.user.as_deref().unwrap_or("")),
            a.hit_count,
            a.status,
            csv_escape(a.assignee.as_deref().unwrap_or("")),
            csv_escape(a.analyst_notes.as_deref().unwrap_or("")),
            csv_escape(a.incident_id.as_deref().unwrap_or("")),
            csv_escape(&a.raw_log),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::render_csv_report;
    use crate::models::{AlertStatus, SecurityAlert, Severity};
    use chrono::Utc;
    use uuid::Uuid;

    #[test]
    fn csv_export_neutralizes_formula_injection() {
        let now = Utc::now();
        let alert = SecurityAlert {
            id: Some(1),
            uuid: Uuid::new_v4().to_string(),
            event_id: "ev-1".into(),
            timestamp: now,
            rule_id: "RULE-1".into(),
            rule_name: "=cmd|' /C calc'!A0".into(),
            severity: Severity::High,
            base_severity: Severity::High,
            risk_score: 75,
            mitre_tactic: "Initial Access".into(),
            mitre_id: "T1190".into(),
            src_ip: Some("203.0.113.10".into()),
            ip_scope: Some("PUBLIC_WAN".into()),
            ioc_label: None,
            user: Some("+admin".into()),
            source_name: "syslog-udp".into(),
            hit_count: 1,
            incident_id: None,
            status: AlertStatus::New,
            assignee: None,
            analyst_notes: Some("@SUM(1+1)".into()),
            raw_log: "-danger".into(),
            updated_at: now,
        };
        let csv = render_csv_report(&[alert]);
        assert!(csv.contains("\"'=cmd|' /C calc'!A0\""));
        assert!(csv.contains("\"'+admin\""));
        assert!(csv.contains("\"'@SUM(1+1)\""));
        assert!(csv.contains("\"'-danger\""));
    }
}
