//! Bounded, sanitized relay telemetry evidence log (`~/.agyctl/relay/evidence.jsonl`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use crate::config::ensure_private_dir;
use crate::relay::classify::{FailureClass, RetryAdvice};

const MAX_EVIDENCE_BYTES: u64 = 4 * 1024 * 1024;

/// Single sanitized request outcome emitted by the loopback relay (zero tokens/bodies).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceRecord {
    pub timestamp: DateTime<Utc>,
    pub alias: String,
    pub host: String,
    pub path: String,
    pub status: u16,
    pub class: FailureClass,
    pub advice: RetryAdvice,
}

pub fn append_evidence(relay_dir: &Path, record: &EvidenceRecord) -> std::io::Result<()> {
    ensure_private_dir(relay_dir)?;
    let path = relay_dir.join("evidence.jsonl");
    if let Ok(meta) = fs::metadata(&path)
        && meta.len() > MAX_EVIDENCE_BYTES
    {
        let backup = relay_dir.join("evidence.jsonl.1");
        let _ = fs::rename(&path, &backup);
    }
    let mut line = serde_json::to_string(record).map_err(std::io::Error::other)?;
    line.push('\n');
    let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
    f.write_all(line.as_bytes())?;
    Ok(())
}

pub fn read_recent_evidence(relay_dir: &Path, minutes: u32) -> Vec<EvidenceRecord> {
    let cutoff = Utc::now() - Duration::minutes(i64::from(minutes));
    let mut out = Vec::new();
    for name in ["evidence.jsonl.1", "evidence.jsonl"] {
        let path = relay_dir.join(name);
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for line in content.lines() {
            if let Ok(rec) = serde_json::from_str::<EvidenceRecord>(line)
                && rec.timestamp >= cutoff
            {
                out.push(rec);
            }
        }
    }
    out
}
