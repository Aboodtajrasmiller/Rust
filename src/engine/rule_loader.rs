use crate::error::{Result, SentinelError};
use crate::models::RuleDefinition;
use regex::Regex;
use std::fs;
use std::path::Path;
use tracing::info;

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub def: RuleDefinition,
    pub regex: Regex,
}

impl CompiledRule {
    pub fn compile(def: RuleDefinition) -> Result<Self> {
        let regex = Regex::new(&def.pattern).map_err(|source| SentinelError::InvalidRegex { rule_id: def.id.clone(), source })?;
        Ok(Self { def, regex })
    }
}

pub fn load_rules_dir<P: AsRef<Path>>(rules_dir: P) -> Result<Vec<CompiledRule>> {
    let dir = rules_dir.as_ref();
    if !dir.exists() {
        return Err(SentinelError::RuleValidation(format!("Rules directory '{}' does not exist", dir.display())));
    }
    let mut compiled = Vec::new();
    let mut entries: Vec<_> = fs::read_dir(dir)?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let content = fs::read_to_string(entry.path())?;
        let defs: Vec<RuleDefinition> = serde_json::from_str(&content)?;
        for def in defs {
            compiled.push(CompiledRule::compile(def)?);
        }
    }
    info!(count = compiled.len(), dir = %dir.display(), "Loaded and compiled detection rules");
    Ok(compiled)
}
