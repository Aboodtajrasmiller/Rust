use chrono::{DateTime, Utc};
use std::collections::{HashMap, VecDeque};

#[derive(Debug)]
pub struct SlidingWindowTracker {
    buckets: HashMap<(String, String), VecDeque<DateTime<Utc>>>,
    max_keys: usize,
}

impl SlidingWindowTracker {
    pub fn new(max_keys: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            max_keys: max_keys.max(1),
        }
    }

    pub fn record_and_count(
        &mut self,
        rule_id: &str,
        actor: &str,
        now: DateTime<Utc>,
        window_secs: i64,
    ) -> usize {
        let key = (rule_id.to_string(), actor.to_string());

        if !self.buckets.contains_key(&key) && self.buckets.len() >= self.max_keys {
            // First try evicting expired entries; if still full, evict the oldest-seen bucket.
            self.gc(now, window_secs.max(60));
            if self.buckets.len() >= self.max_keys {
                if let Some(oldest_key) = self
                    .buckets
                    .iter()
                    .min_by_key(|(_, dq)| dq.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    self.buckets.remove(&oldest_key);
                }
            }
        }

        let deque = self.buckets.entry(key).or_default();
        while let Some(&front) = deque.front() {
            if (now - front).num_seconds() > window_secs {
                deque.pop_front();
            } else {
                break;
            }
        }
        deque.push_back(now);
        deque.len()
    }

    pub fn reset(&mut self, rule_id: &str, actor: &str) {
        self.buckets.remove(&(rule_id.to_string(), actor.to_string()));
    }

    pub fn gc(&mut self, now: DateTime<Utc>, max_age_secs: i64) {
        self.buckets.retain(|_, deque| {
            while let Some(&front) = deque.front() {
                if (now - front).num_seconds() > max_age_secs {
                    deque.pop_front();
                } else {
                    break;
                }
            }
            !deque.is_empty()
        });
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }
}
