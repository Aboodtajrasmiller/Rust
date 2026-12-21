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
