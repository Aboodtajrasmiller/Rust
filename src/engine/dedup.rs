use chrono::{DateTime, Utc};
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct CooldownTracker {
    last_fired: HashMap<(String, String), DateTime<Utc>>,
}

impl CooldownTracker {
    pub fn new() -> Self { Self::default() }
    pub fn should_fire(&mut self, rule_id: &str, actor: &str, now: DateTime<Utc>, cooldown_secs: i64) -> bool {
        if cooldown_secs <= 0 { return true; }
        let key = (rule_id.to_string(), actor.to_string());
        if let Some(&prev) = self.last_fired.get(&key) {
            if (now - prev).num_seconds() < cooldown_secs { return false; }
        }
        self.last_fired.insert(key, now);
        true
    }
    pub fn gc(&mut self, now: DateTime<Utc>, max_age_secs: i64) {
        self.last_fired.retain(|_, ts| (now - *ts).num_seconds() <= max_age_secs);
    }
}
