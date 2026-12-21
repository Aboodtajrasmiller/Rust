use crate::error::Result;
use crate::models::SecurityAlert;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub fn append_jsonl_alert<P: AsRef<Path>>(path: P, alert: &SecurityAlert) -> Result<()> {
    if let Some(parent) = path.as_ref().parent() { fs::create_dir_all(parent)?; }
    let json = serde_json::to_string(alert)?;
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(file, "{}", json)?;
    Ok(())
}
