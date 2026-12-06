//! Holder-aware local Antigravity state cap (`~/.gemini/antigravity-cli` & `~/.gemini/antigravity`).
//!
//! Inspects `presence/*.lock` to avoid touching active conversations, checkpoints idle SQLite
//! `conversation_summaries.db` WAL files, and compresses cold `transcript_full.jsonl` & `cli-*.log`
//! files when total state exceeds `max_bytes`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::Serialize;

use crate::config::AppPaths;

#[derive(Debug, Clone)]
pub struct StateCapConfig {
    pub max_bytes: u64,
    pub older_than_days: u64,
    pub apply: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct StateCapReport {
    pub total_bytes_before: u64,
    pub total_bytes_after: u64,
    pub max_bytes: u64,
    pub active_conversation_locks: usize,
    pub sqlite_checkpointed: Vec<PathBuf>,
    pub compressed_files: Vec<CompressedEntry>,
    pub applied: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompressedEntry {
    pub path: PathBuf,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

/// Evaluate (and optionally apply) the holder-aware state cap across Antigravity CLI and App dirs.
pub fn run_state_cap(paths: &AppPaths, cfg: &StateCapConfig) -> Result<StateCapReport> {
    let roots = [paths.agy_cli_dir(), paths.agy_app_dir()];
    let active_ids = discover_active_presence_ids(&roots);
    let total_before: u64 = roots.iter().map(|r| dir_size(r)).sum();

    let mut report = StateCapReport {
        total_bytes_before: total_before,
        total_bytes_after: total_before,
        max_bytes: cfg.max_bytes,
        active_conversation_locks: active_ids.len(),
        sqlite_checkpointed: Vec::new(),
        compressed_files: Vec::new(),
        applied: cfg.apply,
    };

    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(
            cfg.older_than_days.saturating_mul(86_400),
        ))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    // 1. Checkpoint SQLite summary databases when idle (no active presence locks).
    for root in &roots {
        let db = root.join("conversation_summaries.db");
        if db.exists() && active_ids.is_empty() {
            if cfg.apply {
                if let Ok(conn) = rusqlite::Connection::open(&db) {
                    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                    report.sqlite_checkpointed.push(db);
                }
            } else {
                report.sqlite_checkpointed.push(db);
            }
        }
    }

    // 2. Collect cold compressible logs & transcript_full.jsonl files outside active conversations.
    let mut candidates = Vec::new();
    for root in &roots {
        collect_cold_files(&root.join("log"), cutoff, &active_ids, &mut candidates);
        collect_cold_brain_transcripts(&root.join("brain"), cutoff, &active_ids, &mut candidates);
    }
    // Compress largest cold files first.
    candidates.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut projected_bytes = total_before;
    for (path, size) in candidates {
        if projected_bytes <= cfg.max_bytes {
            break;
        }
        if cfg.apply {
            if let Ok(after) = gzip_file_in_place(&path) {
                projected_bytes = projected_bytes.saturating_sub(size.saturating_sub(after));
                report.compressed_files.push(CompressedEntry {
                    path,
                    bytes_before: size,
                    bytes_after: after,
                });
            }
        } else {
            // Estimate ~25% compressed size for dry-run reporting.
            let est_after = size / 4;
            projected_bytes = projected_bytes.saturating_sub(size.saturating_sub(est_after));
            report.compressed_files.push(CompressedEntry {
                path,
                bytes_before: size,
                bytes_after: est_after,
            });
        }
    }

    report.total_bytes_after = if cfg.apply {
        roots.iter().map(|r| dir_size(r)).sum()
    } else {
        projected_bytes
    };

    Ok(report)
}

fn discover_active_presence_ids(roots: &[PathBuf]) -> HashSet<String> {
    let mut ids = HashSet::new();
    for root in roots {
        let presence_dir = root.join("presence");
        let Ok(entries) = fs::read_dir(presence_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("lock")
                && is_flock_held(&path)
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
            {
                ids.insert(stem.to_string());
            }
        }
    }
    ids
}

#[cfg(unix)]
fn is_flock_held(path: &Path) -> bool {
    use std::os::unix::io::AsRawFd;
    let Ok(f) = File::open(path) else {
        return false;
    };
    let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let _ = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_UN) };
        false
    } else {
        true
    }
}

#[cfg(not(unix))]
fn is_flock_held(_path: &Path) -> bool {
    false
}

fn collect_cold_files(
    dir: &Path,
    cutoff: SystemTime,
    _active_ids: &HashSet<String>,
    out: &mut Vec<(PathBuf, u64)>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("gz") {
            continue;
        }
        if let Ok(modified) = meta.modified()
            && modified < cutoff
            && meta.len() > 4096
        {
            out.push((path, meta.len()));
        }
    }
}

fn collect_cold_brain_transcripts(
    brain_dir: &Path,
    cutoff: SystemTime,
    active_ids: &HashSet<String>,
    out: &mut Vec<(PathBuf, u64)>,
) {
    let Ok(entries) = fs::read_dir(brain_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let conv_dir = entry.path();
        if !conv_dir.is_dir() {
            continue;
        }
        let Some(conv_id) = conv_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if active_ids.contains(conv_id) {
            continue;
        }
        let full_log = conv_dir
            .join(".system_generated")
            .join("logs")
            .join("transcript_full.jsonl");
        if let Ok(meta) = fs::metadata(&full_log)
            && meta.is_file()
            && let Ok(modified) = meta.modified()
            && modified < cutoff
            && meta.len() > 4096
        {
            out.push((full_log, meta.len()));
        }
    }
}

fn gzip_file_in_place(path: &Path) -> std::io::Result<u64> {
    let mut src = File::open(path)?;
    let mut buf = Vec::new();
    src.read_to_end(&mut buf)?;

    let gz_path = PathBuf::from(format!("{}.gz", path.display()));
    let out_file = File::create(&gz_path)?;
    let mut encoder = GzEncoder::new(out_file, Compression::default());
    encoder.write_all(&buf)?;
    let out_file = encoder.finish()?;
    out_file.sync_all()?;

    let gz_size = fs::metadata(&gz_path)?.len();
    fs::remove_file(path)?;
    Ok(gz_size)
}

pub fn dir_size(path: &Path) -> u64 {
    if !path.exists() {
        return 0;
    }
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(entry.path());
            } else if let Ok(meta) = entry.metadata() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}
