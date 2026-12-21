use crate::models::{CanonicalEvent, Outcome};
use regex::Regex;
use std::sync::OnceLock;

static SUDO_CMD: OnceLock<Regex> = OnceLock::new();
static PAM_SESSION: OnceLock<Regex> = OnceLock::new();
static PAM_FAIL: OnceLock<Regex> = OnceLock::new();

pub fn parse(ev: &mut CanonicalEvent) -> bool {
    let cmd_re = SUDO_CMD.get_or_init(|| {
        Regex::new(r"(?i)(?:(?P<user>[a-zA-Z0-9._-]+)\s*:.*)?COMMAND=(?P<cmd>.+)$").expect("valid SUDO_CMD regex")
    });
    if ev.raw_message.contains("COMMAND=") {
        if let Some(caps) = cmd_re.captures(&ev.raw_message) {
            ev.service.get_or_insert_with(|| "sudo".to_string());
            ev.user = caps.name("user").map(|m| m.as_str().to_string());
            ev.action = Some("sudo_exec".to_string());
            ev.outcome = Some(Outcome::Success);
            ev.tags.push("privesc".to_string());
            return true;
        }
    }
    let session_re = PAM_SESSION.get_or_init(|| {
        Regex::new(r"(?i)pam_unix\(sudo:session\): session opened for user (?P<target>\S+)").expect("valid PAM_SESSION regex")
    });
    if let Some(caps) = session_re.captures(&ev.raw_message) {
        ev.service.get_or_insert_with(|| "sudo".to_string());
        ev.user = caps.name("target").map(|m| m.as_str().to_string());
        ev.action = Some("sudo_session_opened".to_string());
        ev.outcome = Some(Outcome::Success);
        ev.tags.push("privesc".to_string());
        return true;
    }
    let fail_re = PAM_FAIL.get_or_init(|| {
        Regex::new(r"(?i)authentication failure.*(?:user=(?P<user>\S+))?").expect("valid PAM_FAIL regex")
    });
    if ev.raw_message.to_lowercase().contains("authentication failure") {
        if let Some(caps) = fail_re.captures(&ev.raw_message) {
            ev.user = caps.name("user").map(|m| m.as_str().to_string());
            ev.action = Some("pam_auth_failure".to_string());
            ev.outcome = Some(Outcome::Failure);
            ev.tags.push("auth".to_string());
            return true;
        }
    }
    false
}
