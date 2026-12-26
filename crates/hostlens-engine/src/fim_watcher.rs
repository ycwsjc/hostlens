//! Pure-Rust SHA-256 baseline helpers and real-time `inotify` File Integrity Monitoring (FIM) daemon.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use notify::event::{
    AccessKind, AccessMode, CreateKind, MetadataKind, ModifyKind, RemoveKind, RenameMode,
};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;
use tracing::{debug, info, warn};

use hostlens_core::models::{now_iso, now_unix};
use hostlens_core::{FimRealtimeEvent, Severity};

use crate::error::{EngineError, EngineResult};

/// Default content of the isolated sandbox protected configuration file.
pub const SANDBOX_CONF_FILENAME: &str = "critical_app.conf";
pub const SANDBOX_BACKUP_FILENAME: &str = "critical_app.conf.orig";
pub const FIM_BASELINE_FILENAME: &str = "fim_baseline.tsv";

const DEFAULT_SANDBOX_CONF: &str = "\
# HostLens Protected Application Configuration (Baseline)
service_name = hostlens-protected-app
allow_root_remote = false
tls_min_version = TLSv1.2
audit_log_enabled = true
max_login_retries = 5
";

/// One entry in the SHA-256 + permission FIM baseline table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FimBaselineEntry {
    pub path: PathBuf,
    pub sha256: String,
    pub perm_octal: String,
}

/// Compute the 64-character lowercase SHA-256 hex digest of a file in pure Rust (`sha2`).
pub fn sha256_file(path: impl AsRef<Path>) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Read a file's octal permission bits (e.g. `"644"`, `"600"`, `"4755"`).
pub fn file_perm_octal(path: impl AsRef<Path>) -> String {
    let Ok(meta) = fs::metadata(path) else {
        return "000".to_string();
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        format!("{:o}", meta.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        if meta.permissions().readonly() {
            "444".to_string()
        } else {
            "644".to_string()
        }
    }
}

/// Return the path to the isolated sandbox protected configuration file.
pub fn sandbox_conf_path(sandbox_dir: impl AsRef<Path>) -> PathBuf {
    sandbox_dir.as_ref().join(SANDBOX_CONF_FILENAME)
}

/// Return the path to the pristine baseline backup of the sandbox configuration file.
pub fn sandbox_backup_path(data_dir: impl AsRef<Path>) -> PathBuf {
    data_dir
        .as_ref()
        .join("backups")
        .join(SANDBOX_BACKUP_FILENAME)
}

/// Return the path to the persisted FIM baseline TSV file.
pub fn fim_baseline_path(data_dir: impl AsRef<Path>) -> PathBuf {
    data_dir.as_ref().join(FIM_BASELINE_FILENAME)
}

/// Ensure `<data_dir>/backups`, `<sandbox_dir>`, the pristine backup, and the sandbox config exist.
pub fn ensure_sandbox_config(
    data_dir: impl AsRef<Path>,
    sandbox_dir: impl AsRef<Path>,
) -> EngineResult<(PathBuf, PathBuf)> {
    let data_dir = data_dir.as_ref();
    let sandbox_dir = sandbox_dir.as_ref();
    let backups_dir = data_dir.join("backups");

    fs::create_dir_all(&backups_dir).map_err(|source| EngineError::Io {
        path: backups_dir.clone(),
        source,
    })?;
    fs::create_dir_all(sandbox_dir).map_err(|source| EngineError::Io {
        path: sandbox_dir.to_path_buf(),
        source,
    })?;

    let backup = sandbox_backup_path(data_dir);
    let conf = sandbox_conf_path(sandbox_dir);

    if !backup.exists() {
        fs::write(&backup, DEFAULT_SANDBOX_CONF).map_err(|source| EngineError::Io {
            path: backup.clone(),
            source,
        })?;
    }
    if !conf.exists() {
        fs::copy(&backup, &conf).map_err(|source| EngineError::Io {
            path: conf.clone(),
            source,
        })?;
        set_mode_if_unix(&conf, 0o644);
    }

    Ok((conf, backup))
}

/// Collect the deduplicated set of monitored FIM target paths (configured paths + sandbox config).
pub fn collect_fim_targets(fim_paths: &[String], sandbox_dir: impl AsRef<Path>) -> Vec<PathBuf> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    for p in fim_paths {
        let trimmed = p.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pb = PathBuf::from(trimmed);
        if seen.insert(pb.clone()) {
            targets.push(pb);
        }
    }

    let sandbox_conf = sandbox_conf_path(sandbox_dir);
    if seen.insert(sandbox_conf.clone()) {
        targets.push(sandbox_conf);
    }

    targets
}

/// Compute SHA-256 hashes & permissions for all existing monitored paths and persist the TSV baseline.
pub fn init_fim_baseline(
    data_dir: impl AsRef<Path>,
    sandbox_dir: impl AsRef<Path>,
    fim_paths: &[String],
) -> EngineResult<Vec<FimBaselineEntry>> {
    let data_dir = data_dir.as_ref();
    let sandbox_dir = sandbox_dir.as_ref();
    let _ = ensure_sandbox_config(data_dir, sandbox_dir)?;

    let targets = collect_fim_targets(fim_paths, sandbox_dir);
    let mut entries = Vec::new();
    let mut tsv = String::new();

    for path in targets {
        if !path.is_file() {
            continue;
        }
        let Ok(hash) = sha256_file(&path) else {
            continue;
        };
        let perm = file_perm_octal(&path);
        tsv.push_str(&format!("{}\t{}\t{}\n", path.display(), hash, perm));
        entries.push(FimBaselineEntry {
            path,
            sha256: hash,
            perm_octal: perm,
        });
    }

    let baseline_file = fim_baseline_path(data_dir);
    fs::write(&baseline_file, tsv).map_err(|source| EngineError::Io {
        path: baseline_file,
        source,
    })?;

    Ok(entries)
}

/// Load persisted FIM baseline entries from `<data_dir>/fim_baseline.tsv`.
pub fn load_fim_baseline(data_dir: impl AsRef<Path>) -> EngineResult<Vec<FimBaselineEntry>> {
    let path = fim_baseline_path(data_dir);
    let content = fs::read_to_string(&path).map_err(|source| EngineError::Io {
        path: path.clone(),
        source,
    })?;
    Ok(parse_fim_baseline(&content))
}

/// Parse tab-separated FIM baseline text (`path\tsha256\tperm`).
pub fn parse_fim_baseline(content: &str) -> Vec<FimBaselineEntry> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let (Some(p), Some(hash), Some(perm)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if !p.is_empty() && !hash.is_empty() {
            entries.push(FimBaselineEntry {
                path: PathBuf::from(p),
                sha256: hash.to_string(),
                perm_octal: perm.to_string(),
            });
        }
    }
    entries
}

/// Live handle owning the OS file watcher (`inotify` on Linux) and shared baseline cache.
pub struct FimWatcherHandle {
    _watcher: RecommendedWatcher,
    active: Arc<AtomicBool>,
    baseline_cache: Arc<RwLock<HashMap<PathBuf, FimBaselineEntry>>>,
    watched_targets: Arc<RwLock<HashSet<PathBuf>>>,
}

impl FimWatcherHandle {
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// Update the in-memory expected hashes & permissions after a baseline refresh.
    pub fn refresh_baseline(&self, entries: &[FimBaselineEntry]) {
        if let Ok(mut map) = self.baseline_cache.write() {
            map.clear();
            for e in entries {
                map.insert(normalize_watch_key(&e.path), e.clone());
            }
        }
        if let Ok(mut targets) = self.watched_targets.write() {
            for e in entries {
                targets.insert(normalize_watch_key(&e.path));
            }
        }
    }
}

impl Drop for FimWatcherHandle {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Relaxed);
    }
}

/// Start the native `inotify` (Linux) / OS file watcher daemon for all configured FIM paths.
///
/// Parent directories are watched non-recursively so atomic replacements (`mv`, `sed -i`,
/// `vim`) and delete/recreate cycles continue firing events reliably without losing inodes.
pub fn start_fim_watcher(
    node_id: String,
    targets: &[PathBuf],
    initial_baseline: &[FimBaselineEntry],
    tx: broadcast::Sender<FimRealtimeEvent>,
    active_flag: Arc<AtomicBool>,
) -> EngineResult<FimWatcherHandle> {
    let mut baseline_map = HashMap::new();
    let mut target_set = HashSet::new();
    let mut parent_dirs = HashSet::new();

    for path in targets {
        let key = normalize_watch_key(path);
        target_set.insert(key);
        if let Some(parent) = path.parent() {
            if parent.exists() {
                parent_dirs
                    .insert(fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()));
            }
        }
    }
    for entry in initial_baseline {
        let key = normalize_watch_key(&entry.path);
        target_set.insert(key.clone());
        baseline_map.insert(key, entry.clone());
        if let Some(parent) = entry.path.parent() {
            if parent.exists() {
                parent_dirs
                    .insert(fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf()));
            }
        }
    }

    let baseline_cache = Arc::new(RwLock::new(baseline_map));
    let watched_targets = Arc::new(RwLock::new(target_set));
    let recent_dedup: Arc<Mutex<HashMap<String, Instant>>> = Arc::new(Mutex::new(HashMap::new()));

    let cb_baseline = Arc::clone(&baseline_cache);
    let cb_targets = Arc::clone(&watched_targets);
    let cb_dedup = Arc::clone(&recent_dedup);

    let mut watcher = notify::recommended_watcher(move |res: Result<Event, notify::Error>| {
        let t0 = Instant::now();
        let event = match res {
            Ok(ev) => ev,
            Err(err) => {
                warn!(error = %err, "FIM watcher event error");
                return;
            }
        };

        let Some(event_kind_str) = classify_notify_kind(&event.kind) else {
            return;
        };

        for raw_path in &event.paths {
            let key = normalize_watch_key(raw_path);
            let is_watched = cb_targets
                .read()
                .map(|set| set.contains(&key))
                .unwrap_or(false);
            if !is_watched {
                continue;
            }

            let baseline = cb_baseline.read().ok().and_then(|m| m.get(&key).cloned());
            let expected_hash = baseline.as_ref().map(|b| b.sha256.clone());
            let expected_perm = baseline.as_ref().map(|b| b.perm_octal.clone());

            let (actual_hash, actual_perm, file_mtime) = if raw_path.is_file() {
                let h = sha256_file(raw_path).ok();
                let p = Some(file_perm_octal(raw_path));
                let mt = fs::metadata(raw_path).and_then(|m| m.modified()).ok();
                (h, p, mt)
            } else {
                (None, None, None)
            };

            // Avoid false tamper alerts when a file is restored back to its exact baseline.
            if matches!(event_kind_str, "MODIFY" | "ATTRIB" | "CREATE") {
                if let (Some(exp_h), Some(act_h)) = (&expected_hash, &actual_hash) {
                    let perm_matches = match (&expected_perm, &actual_perm) {
                        (Some(ep), Some(ap)) => ep == ap,
                        _ => true,
                    };
                    if exp_h == act_h && perm_matches {
                        debug!(path = %raw_path.display(), "FIM event matches baseline; skipping");
                        continue;
                    }
                }
            }

            // Leading-edge dedup within 150ms for identical state transitions (0ms added delay).
            let dedup_key = format!(
                "{}|{}|{}|{}",
                raw_path.display(),
                event_kind_str,
                actual_hash.as_deref().unwrap_or("<none>"),
                actual_perm.as_deref().unwrap_or("<none>")
            );
            if let Ok(mut seen) = cb_dedup.lock() {
                let now_inst = Instant::now();
                seen.retain(|_, ts| now_inst.duration_since(*ts) < Duration::from_secs(5));
                if let Some(prev_ts) = seen.get(&dedup_key) {
                    if now_inst.duration_since(*prev_ts) < Duration::from_millis(150) {
                        continue;
                    }
                }
                seen.insert(dedup_key, now_inst);
            }

            let processing_ms = t0.elapsed().as_millis() as u64;
            let latency_ms = file_mtime
                .and_then(|mt| SystemTime::now().duration_since(mt).ok())
                .filter(|d| *d < Duration::from_secs(5))
                .map(|d| (d.as_millis() as u64).max(processing_ms))
                .unwrap_or(processing_ms)
                .max(1);

            let severity = match event_kind_str {
                "DELETE" | "MOVE" | "MODIFY" => Severity::Critical,
                "ATTRIB" => Severity::High,
                _ => Severity::Medium,
            };

            let display_path = baseline
                .as_ref()
                .map(|b| b.path.display().to_string())
                .unwrap_or_else(|| raw_path.display().to_string());

            let detail_label = match event_kind_str {
                "MODIFY" => "文件内容发生实时篡改",
                "ATTRIB" => "文件权限或元数据属性变更",
                "DELETE" => "受控文件被实时删除",
                "MOVE" => "受控文件被移动或替换",
                "CREATE" => "受控路径发生文件新建",
                _ => "受控文件状态变更",
            };

            let message = format!(
                "inotify 毫秒级监控捕获 {}（{}，检测耗时 {} ms）",
                display_path, detail_label, latency_ms
            );

            let fim_event = FimRealtimeEvent {
                node_id: node_id.clone(),
                path: display_path,
                event_kind: event_kind_str.to_string(),
                detected_at: now_iso(),
                timestamp: now_unix(),
                latency_ms,
                expected_hash,
                actual_hash,
                severity,
                message,
            };

            let _ = tx.send(fim_event);
        }
    })
    .map_err(|e| EngineError::Watcher(e.to_string()))?;

    let mut watched_count = 0usize;
    for dir in parent_dirs {
        match watcher.watch(&dir, RecursiveMode::NonRecursive) {
            Ok(()) => watched_count += 1,
            Err(err) => warn!(dir = %dir.display(), error = %err, "failed to watch FIM parent dir"),
        }
    }

    active_flag.store(watched_count > 0, Ordering::Relaxed);
    info!(
        watched_dirs = watched_count,
        watched_files = targets.len(),
        "started real-time FIM watcher"
    );

    Ok(FimWatcherHandle {
        _watcher: watcher,
        active: active_flag,
        baseline_cache,
        watched_targets,
    })
}

/// Map a `notify::EventKind` into the canonical HostLens FIM event kind string.
/// Covers direct writes, `IN_CLOSE_WRITE`, metadata/permission changes, deletions,
/// creations, and atomic rename replacements (`passwd`/`usermod`/`vim`).
pub fn classify_notify_kind(kind: &EventKind) -> Option<&'static str> {
    match kind {
        EventKind::Modify(ModifyKind::Data(_))
        | EventKind::Modify(ModifyKind::Any)
        | EventKind::Modify(ModifyKind::Other)
        | EventKind::Access(AccessKind::Close(AccessMode::Write)) => Some("MODIFY"),
        EventKind::Modify(ModifyKind::Metadata(MetadataKind::Permissions))
        | EventKind::Modify(ModifyKind::Metadata(MetadataKind::Ownership))
        | EventKind::Modify(ModifyKind::Metadata(MetadataKind::Any))
        | EventKind::Modify(ModifyKind::Metadata(_)) => Some("ATTRIB"),
        EventKind::Modify(ModifyKind::Name(RenameMode::Any))
        | EventKind::Modify(ModifyKind::Name(_)) => Some("MOVE"),
        EventKind::Remove(RemoveKind::File)
        | EventKind::Remove(RemoveKind::Any)
        | EventKind::Remove(_) => Some("DELETE"),
        EventKind::Create(CreateKind::File)
        | EventKind::Create(CreateKind::Any)
        | EventKind::Create(_) => Some("CREATE"),
        _ => None,
    }
}

/// Normalize a path key so parent symlinks match events reported by the kernel watcher.
fn normalize_watch_key(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(fname)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(fname);
        }
    }
    path.to_path_buf()
}

fn set_mode_if_unix(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}
