use crate::error::Result;
use crate::intel::classify_ip;
use crate::models::{CanonicalEvent, IpContext};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IocEntry {
    pub indicator: String,
    pub ioc_type: String,
    pub reputation: String,
    pub category: String,
    pub confidence: u8,
}

#[derive(Debug, Default, Clone)]
pub struct IocStore {
    ip_iocs: HashMap<String, IocEntry>,
    user_iocs: HashMap<String, IocEntry>,
    ua_iocs: Vec<IocEntry>,
    allowlisted_ips: HashSet<String>,
}

impl IocStore {
    pub fn load<P: AsRef<Path>>(intel_path: P, allowlist_path: P) -> Result<Self> {
        let mut store = Self::default();
        if intel_path.as_ref().exists() {
            let raw = fs::read_to_string(intel_path.as_ref())?;
            let entries: Vec<IocEntry> = serde_json::from_str(&raw)?;
            for entry in entries {
                match entry.ioc_type.to_lowercase().as_str() {
                    "ip" => { store.ip_iocs.insert(entry.indicator.clone(), entry); }
                    "user" => { store.user_iocs.insert(entry.indicator.to_lowercase(), entry); }
                    "user_agent" | "ua" => { store.ua_iocs.push(entry); }
                    _ => {}
                }
            }
            info!(ips = store.ip_iocs.len(), users = store.user_iocs.len(), uas = store.ua_iocs.len(), "Loaded threat intelligence IOCs");
        } else {
            warn!(path = %intel_path.as_ref().display(), "Threat intel file not found; starting empty");
        }
        if allowlist_path.as_ref().exists() {
            let raw = fs::read_to_string(allowlist_path.as_ref())?;
            let ips: Vec<String> = serde_json::from_str(&raw)?;
            for ip in ips { store.allowlisted_ips.insert(ip); }
            info!(count = store.allowlisted_ips.len(), "Loaded allowlisted IPs");
        }
        Ok(store)
    }
    pub fn is_allowlisted(&self, ip: &str) -> bool {
        self.allowlisted_ips.contains(ip)
    }
    pub fn enrich_event(&self, event: &CanonicalEvent) -> Option<IpContext> {
        let ip = event.src_ip.as_deref()?;
        let scope = classify_ip(ip);
        if let Some(ioc) = self.ip_iocs.get(ip) {
            return Some(IpContext { ip: ip.to_string(), scope, ioc_label: Some(format!("{} ({})", ioc.category, ioc.reputation)), ioc_confidence: Some(ioc.confidence) });
        }
        if let Some(ua) = event.http_user_agent.as_deref() {
            let ua_lower = ua.to_lowercase();
            for ioc in &self.ua_iocs {
                if ua_lower.contains(&ioc.indicator.to_lowercase()) {
                    return Some(IpContext { ip: ip.to_string(), scope, ioc_label: Some(format!("UA: {} ({})", ioc.indicator, ioc.category)), ioc_confidence: Some(ioc.confidence) });
                }
            }
        }
        if let Some(user) = event.user.as_deref() {
            if let Some(ioc) = self.user_iocs.get(&user.to_lowercase()) {
                return Some(IpContext { ip: ip.to_string(), scope, ioc_label: Some(format!("User: {} ({})", user, ioc.category)), ioc_confidence: Some(ioc.confidence) });
            }
        }
        Some(IpContext { ip: ip.to_string(), scope, ioc_label: None, ioc_confidence: None })
    }
}
