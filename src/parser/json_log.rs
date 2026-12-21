use crate::models::CanonicalEvent;
use serde_json::Value;

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let Ok(v) = serde_json::from_str::<Value>(&ev.raw_message) else { return false; };
    let Some(obj) = v.as_object() else { return false; };
    ev.src_ip = pick_str(obj, &["src_ip", "ip", "client_ip", "remote_addr"]);
    ev.user = pick_str(obj, &["user", "username", "actor"]);
    ev.service = ev.service.take().or_else(|| pick_str(obj, &["service", "app", "logger"]));
    ev.action = pick_str(obj, &["action", "event"]);
    ev.http_status = ["status", "status_code", "code"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_u64))
        .map(|n| n as u16);
    ev.tags.push("json".to_string());
    true
}

fn pick_str(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| obj.get(*k).and_then(Value::as_str)).map(String::from)
}
