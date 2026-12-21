use crate::models::{CanonicalEvent, Outcome};
use regex::Regex;
use std::sync::OnceLock;

static WEB_RE: OnceLock<Regex> = OnceLock::new();

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let re = WEB_RE.get_or_init(|| {
        Regex::new(r#"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+(?P<user>\S+)\s+\[[^\]]+\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[\d.]+"\s+(?P<status>\d{3})(?:\s+\d+\s+"[^"]*"\s+"(?P<ua>[^"]*)")?"#).expect("valid WEB_RE regex")
    });
    let Some(caps) = re.captures(&ev.raw_message) else { return false; };
    ev.service.get_or_insert_with(|| "http".to_string());
    ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
    ev.user = caps.name("user").map(|m| m.as_str()).filter(|u| *u != "-").map(String::from);
    ev.http_method = caps.name("method").map(|m| m.as_str().to_string());
    ev.http_path = caps.name("path").map(|m| double_url_decode(m.as_str()));
    ev.http_status = caps.name("status").and_then(|m| m.as_str().parse().ok());
    ev.http_user_agent = caps.name("ua").map(|m| m.as_str().to_string());
    ev.action = Some("http_request".to_string());
    ev.outcome = Some(match ev.http_status {
        Some(s) if s >= 400 => Outcome::Failure,
        Some(_) => Outcome::Success,
        None => Outcome::Unknown,
    });
    ev.tags.push("web".to_string());
    true
}

fn double_url_decode(input: &str) -> String {
    let first = urlencoding::decode(input).map(|c| c.into_owned()).unwrap_or_else(|_| input.to_string());
    urlencoding::decode(&first).map(|c| c.into_owned()).unwrap_or(first)
}
