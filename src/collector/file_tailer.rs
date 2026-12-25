use crate::collector::{try_emit, CollectorMetrics};
use crate::models::{RawEvent, SourceType};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::SeekFrom;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::fs::{self, File};
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, BufReader};
use tokio::sync::mpsc::Sender;
use tokio::sync::Mutex;
use tokio::time::{sleep, Duration};
use tracing::{info, warn};

const MAX_LINE_BYTES: usize = 65_536;

/// Truncates a string slice to at most `max_bytes` bytes on a valid UTF-8 char boundary.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileCheckpoint {
    pub inode: u64,
    pub offset: u64,
}

#[derive(Debug, Default, Clone)]
pub struct CheckpointStore {
    path: PathBuf,
    entries: Arc<Mutex<HashMap<String, FileCheckpoint>>>,
}

impl CheckpointStore {
    pub fn load(path: PathBuf) -> Self {
        let initial = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, FileCheckpoint>>(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            entries: Arc::new(Mutex::new(initial)),
        }
    }
    pub async fn get(&self, key: &str) -> Option<FileCheckpoint> {
        self.entries.lock().await.get(key).cloned()
    }
    pub async fn set(&self, key: String, inode: u64, offset: u64) {
        self.entries.lock().await.insert(key, FileCheckpoint { inode, offset });
    }
    pub async fn persist(&self) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).await?;
        }
        let snapshot = self.entries.lock().await.clone();
        let json = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp_path = self.path.with_extension("json.tmp");
        fs::write(&tmp_path, json).await?;
        fs::rename(&tmp_path, &self.path).await?;
        Ok(())
    }
}

pub async fn run_file_tailer(
    path: PathBuf,
    from_start: bool,
    tx: Sender<RawEvent>,
    metrics: Arc<CollectorMetrics>,
    checkpoints: CheckpointStore,
) {
    let key = path.to_string_lossy().to_string();
    let source_label = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| key.clone());

    loop {
        if !path.exists() {
            warn!(file = %key, "Log file not found yet; waiting 2s");
            sleep(Duration::from_secs(2)).await;
            continue;
        }
        let meta = match fs::metadata(&path).await {
            Ok(m) => m,
            Err(e) => {
                warn!(file = %key, error = %e, "Cannot stat log file; retrying");
                sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        let mut current_inode = meta.ino();
        let mut offset = if from_start {
            0
        } else if let Some(cp) = checkpoints.get(&key).await {
            if cp.inode == current_inode && cp.offset <= meta.len() { cp.offset } else { 0 }
        } else {
            meta.len()
        };

        let mut file = match File::open(&path).await {
            Ok(f) => f,
            Err(e) => {
                warn!(file = %key, error = %e, "Failed to open log file; retrying");
                sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        if let Err(e) = file.seek(SeekFrom::Start(offset)).await {
            warn!(file = %key, error = %e, "Failed to seek; starting from 0");
            offset = 0;
            let _ = file.seek(SeekFrom::Start(0)).await;
        }

        info!(file = %key, inode = current_inode, offset, "Tailing log file");
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut idle_ticks = 0u32;

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => {
                    idle_ticks += 1;
                    if idle_ticks % 5 == 0 {
                        checkpoints.set(key.clone(), current_inode, offset).await;
                        if let Some(new_meta) = stat_opt(&path).await {
                            if new_meta.ino() != current_inode {
                                info!(file = %key, "Detected inode rotation; reopening");
                                break;
                            }
                            if new_meta.len() < offset {
                                info!(file = %key, "Detected copytruncate; resetting offset");
                                current_inode = new_meta.ino();
                                offset = 0;
                                break;
                            }
                        } else {
                            warn!(file = %key, "File temporarily missing; reopening");
                            break;
                        }
                    }
                    sleep(Duration::from_millis(200)).await;
                }
                Ok(bytes) => {
                    idle_ticks = 0;
                    offset += bytes as u64;
                    let safe_line = if line.len() > MAX_LINE_BYTES {
                        line[..MAX_LINE_BYTES].to_string()
                    } else {
                        line.trim_end_matches(&['\r', '\n'][..]).to_string()
                    };
                    if !safe_line.is_empty() {
                        let event = RawEvent {
                            source_type: SourceType::FileTail,
                            source_name: source_label.clone(),
                            host: None,
                            service: None,
                            pid: None,
                            raw_message: safe_line,
                            received_at: Utc::now(),
                        };
                        if !try_emit(&tx, event, &metrics) && tx.is_closed() {
                            checkpoints.set(key.clone(), current_inode, offset).await;
                            let _ = checkpoints.persist().await;
                            return;
                        }
                    }
                }
                Err(e) => {
                    warn!(file = %key, error = %e, "Read error; reopening file");
                    break;
                }
            }
        }
        checkpoints.set(key.clone(), current_inode, offset).await;
        sleep(Duration::from_millis(300)).await;
    }
}

async fn stat_opt(path: &Path) -> Option<std::fs::Metadata> {
    fs::metadata(path).await.ok()
}

#[cfg(test)]
mod tests {
    use super::truncate_utf8;

    #[test]
    fn utf8_truncation_respects_char_boundaries() {
        let s = "hi-🚀-ok";
        assert_eq!(truncate_utf8(s, 3), "hi-");
        assert_eq!(truncate_utf8(s, 5), "hi-");
        assert_eq!(truncate_utf8(s, 7), "hi-🚀");
        assert_eq!(truncate_utf8(s, 100), s);
    }
}
