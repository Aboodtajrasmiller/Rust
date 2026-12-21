use crate::models::{CanonicalEvent, RawEvent};
use crate::parser::{json_log, openssh, sudo_pam, web_combined};

pub fn parse_event(raw: RawEvent, default_host: &str) -> CanonicalEvent {
    let mut ev = CanonicalEvent::from_raw(raw, default_host);
    let trimmed = ev.raw_message.trim_start();
    if trimmed.starts_with('{') && json_log::parse(&mut ev) {
        return ev;
    }
    if openssh::parse(&mut ev) { return ev; }
    if sudo_pam::parse(&mut ev) { return ev; }
    if web_combined::parse(&mut ev) { return ev; }
    ev
}
