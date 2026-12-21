use crate::models::{CanonicalEvent, Outcome};
use regex::Regex;
use std::sync::OnceLock;

static SSH_FAILED: OnceLock<Regex> = OnceLock::new();
static SSH_ACCEPTED: OnceLock<Regex> = OnceLock::new();
static SSH_INVALID_USER: OnceLock<Regex> = OnceLock::new();

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let failed_re = SSH_FAILED.get_or_init(|| {
        Regex::new(r"(?i)Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)").expect("valid SSH_FAILED regex")
    });
    if let Some(caps) = failed_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sshd".to_string());
        ev.user = caps.name("user").map(|m| m.as_str().to_string());
        ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
        ev.src_port = caps.name("port").and_then(|m| m.as_str().parse().ok());
        ev.action = Some("ssh_login_failed".to_string());
        ev.outcome = Some(Outcome::Failure);
        ev.tags.push("auth".to_string());
        return true;
    }
    let accepted_re = SSH_ACCEPTED.get_or_init(|| {
        Regex::new(r"(?i)Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)").expect("valid SSH_ACCEPTED regex")
    });
    if let Some(caps) = accepted_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sshd".to_string());
        ev.user = caps.name("user").map(|m| m.as_str().to_string());
        ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
        ev.src_port = caps.name("port").and_then(|m| m.as_str().parse().ok());
        ev.action = Some("ssh_login_accepted".to_string());
        ev.outcome = Some(Outcome::Success);
        ev.tags.push("auth".to_string());
        return true;
    }
    let invalid_re = SSH_INVALID_USER.get_or_init(|| {
        Regex::new(r"(?i)Invalid user (?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}) port (?P<port>\d+)").expect("valid SSH_INVALID_USER regex")
    });
    if let Some(caps) = invalid_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sshd".to_string());
        ev.user = caps.name("user").map(|m| m.as_str().to_string());
        ev.src_ip = caps.name("ip").map(|m| m.as_str().to_string());
        ev.src_port = caps.name("port").and_then(|m| m.as_str().parse().ok());
        ev.action = Some("ssh_invalid_user".to_string());
        ev.outcome = Some(Outcome::Failure);
        ev.tags.push("auth".to_string());
        return true;
    }
    false
}
