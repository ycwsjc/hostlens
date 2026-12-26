use std::fs;
use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use hostlens_core::{
    models::{now_iso, now_unix},
    AuditEntry, MetricHistoryPoint, MetricHistoryResponse, MetricSnapshot, NodeMode, NodeStatus,
    NodeSummary, SecurityScanResult, ThresholdConfig, WebhookTarget,
};
use rusqlite::{params, Connection, OptionalExtension};

const MAX_SCANS_PER_NODE: i64 = 200;
const MAX_AUDIT_LOGS: i64 = 2000;
const NODE_DEGRADED_SECS: i64 = 90;
const NODE_OFFLINE_SECS: i64 = 300;
/// Maximum number of managed nodes allowed in SQLite to prevent unbounded table-flood DoS.
pub const MAX_MANAGED_NODES: usize = 128;

/// Thread-safe multi-node SQLite WAL persistence layer using bundled `rusqlite`.
pub struct StorageManager {
    conn: Mutex<Connection>,
    default_thresholds: ThresholdConfig,
}

impl StorageManager {
    /// Open or create the SQLite WAL database at `db_path`.
    pub fn open(
        db_path: impl AsRef<Path>,
        default_thresholds: ThresholdConfig,
        default_webhooks: &[WebhookTarget],
    ) -> Result<Self> {
        let path = db_path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).with_context(|| {
                    format!("failed to create storage directory {}", parent.display())
                })?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("failed to open SQLite database {}", path.display()))?;
        Self::init_connection(conn, default_thresholds, default_webhooks)
    }

    /// Open an isolated in-memory SQLite database for tests and stateless CLI runs.
    #[cfg(test)]
    pub fn open_in_memory(
        default_thresholds: ThresholdConfig,
        default_webhooks: &[WebhookTarget],
    ) -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory SQLite")?;
        Self::init_connection(conn, default_thresholds, default_webhooks)
    }

    fn init_connection(
        conn: Connection,
        default_thresholds: ThresholdConfig,
        default_webhooks: &[WebhookTarget],
    ) -> Result<Self> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS nodes (
                node_id TEXT PRIMARY KEY,
                hostname TEXT NOT NULL,
                ip TEXT NOT NULL,
                os TEXT NOT NULL,
                kernel TEXT NOT NULL,
                arch TEXT NOT NULL DEFAULT '',
                agent_version TEXT NOT NULL DEFAULT '',
                mode TEXT NOT NULL DEFAULT 'hub',
                last_seen INTEGER NOT NULL,
                last_seen_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'online',
                score INTEGER NOT NULL DEFAULT 100,
                active_threats INTEGER NOT NULL DEFAULT 0,
                rss_kb INTEGER NOT NULL DEFAULT 0,
                fim_watcher_active INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS idx_nodes_last_seen ON nodes(last_seen);

            CREATE TABLE IF NOT EXISTS metrics_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                ts INTEGER NOT NULL,
                collected_at TEXT NOT NULL,
                cpu_pct REAL NOT NULL,
                cpu_user REAL NOT NULL,
                cpu_sys REAL NOT NULL,
                load_1m REAL NOT NULL,
                load_5m REAL NOT NULL,
                load_15m REAL NOT NULL,
                mem_pct REAL NOT NULL,
                mem_used_mb INTEGER NOT NULL,
                mem_total_mb INTEGER NOT NULL,
                disk_pct REAL NOT NULL,
                disk_read_kbs REAL NOT NULL,
                disk_write_kbs REAL NOT NULL,
                net_rx_kbs REAL NOT NULL,
                net_tx_kbs REAL NOT NULL,
                raw_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_metrics_node_ts ON metrics_history(node_id, ts);
            CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics_history(ts);

            CREATE TABLE IF NOT EXISTS security_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                ts INTEGER NOT NULL,
                scanned_at TEXT NOT NULL,
                score INTEGER NOT NULL,
                total_findings INTEGER NOT NULL,
                critical_count INTEGER NOT NULL,
                high_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_scans_node_ts ON security_scans(node_id, ts);

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                node_id TEXT NOT NULL DEFAULT 'local',
                category TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                message TEXT NOT NULL,
                command TEXT NOT NULL DEFAULT '',
                remote_addr TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_audit_node_ts ON audit_logs(node_id, ts);
            CREATE INDEX IF NOT EXISTS idx_audit_cat_ts ON audit_logs(category, ts);

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            ",
        )
        .context("failed to initialize SQLite schema")?;

        let now = now_iso();
        let existing_th: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'thresholds'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if existing_th.is_none() {
            let json = serde_json::to_string(&default_thresholds)?;
            conn.execute(
                "INSERT INTO settings(key, value_json, updated_at) VALUES ('thresholds', ?1, ?2)",
                params![json, now],
            )?;
        }

        let existing_wh: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'webhooks'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if existing_wh.is_none() {
            let json = serde_json::to_string(default_webhooks)?;
            conn.execute(
                "INSERT INTO settings(key, value_json, updated_at) VALUES ('webhooks', ?1, ?2)",
                params![json, now],
            )?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
            default_thresholds,
        })
    }

    /// Insert or update a managed node summary record.
    pub fn upsert_node(&self, node: &NodeSummary) -> Result<()> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        Self::upsert_node_inner(&conn, node)
    }

    /// Atomically insert or update a managed node while enforcing a maximum managed node cap.
    /// Existing nodes can always update; brand-new nodes are rejected when `count >= max_nodes`.
    /// Returns `Ok(true)` if the node was newly inserted, `Ok(false)` if updated, or `Err` if capped.
    pub fn upsert_node_capped(
        &self,
        node: &NodeSummary,
        max_nodes: usize,
    ) -> Result<Result<bool, usize>> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM nodes WHERE node_id = ?1",
                params![node.node_id],
                |row| row.get(0),
            )
            .optional()?;
        if exists.is_none() {
            let count: i64 = conn.query_row("SELECT COUNT(*) FROM nodes", [], |row| row.get(0))?;
            if (count.max(0) as usize) >= max_nodes {
                return Ok(Err(max_nodes));
            }
        }
        Self::upsert_node_inner(&conn, node)?;
        Ok(Ok(exists.is_none()))
    }

    fn upsert_node_inner(conn: &Connection, node: &NodeSummary) -> Result<()> {
        let mode_str = node_mode_to_str(node.mode);
        let status_str = node_status_to_str(node.status);
        conn.execute(
            "
            INSERT INTO nodes (
                node_id, hostname, ip, os, kernel, arch, agent_version, mode,
                last_seen, last_seen_at, status, score, active_threats, rss_kb, fim_watcher_active
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(node_id) DO UPDATE SET
                hostname = excluded.hostname,
                ip = excluded.ip,
                os = excluded.os,
                kernel = excluded.kernel,
                arch = excluded.arch,
                agent_version = excluded.agent_version,
                mode = excluded.mode,
                last_seen = excluded.last_seen,
                last_seen_at = excluded.last_seen_at,
                status = excluded.status,
                score = excluded.score,
                active_threats = excluded.active_threats,
                rss_kb = CASE WHEN excluded.rss_kb > 0 THEN excluded.rss_kb ELSE nodes.rss_kb END,
                fim_watcher_active = excluded.fim_watcher_active
            ",
            params![
                node.node_id,
                node.hostname,
                node.ip,
                node.os,
                node.kernel,
                node.arch,
                node.agent_version,
                mode_str,
                node.last_seen,
                node.last_seen_at,
                status_str,
                node.score as i64,
                node.active_threats as i64,
                node.rss_kb as i64,
                if node.fim_watcher_active { 1i64 } else { 0i64 },
            ],
        )?;
        Ok(())
    }

    /// Update only security score and threat count for an existing node.
    pub fn update_node_security(
        &self,
        node_id: &str,
        score: u32,
        active_threats: usize,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        conn.execute(
            "UPDATE nodes SET score = ?1, active_threats = ?2, last_seen = ?3, last_seen_at = ?4 WHERE node_id = ?5",
            params![score as i64, active_threats as i64, now_unix(), now_iso(), node_id],
        )?;
        Ok(())
    }

    /// List all known nodes with live staleness evaluation; local node is ordered first.
    pub fn list_nodes(&self, local_node_id: &str, now_ts: i64) -> Result<Vec<NodeSummary>> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let mut stmt = conn.prepare(
            "
            SELECT node_id, hostname, ip, os, kernel, arch, agent_version, mode,
                   last_seen, last_seen_at, status, score, active_threats, rss_kb, fim_watcher_active
            FROM nodes
            ORDER BY CASE WHEN node_id = ?1 THEN 0 ELSE 1 END, last_seen DESC, node_id ASC
            ",
        )?;
        let rows = stmt.query_map(params![local_node_id], |row| {
            let node_id: String = row.get(0)?;
            let mode_str: String = row.get(7)?;
            let last_seen: i64 = row.get(8)?;
            let stored_status: String = row.get(10)?;
            let status = if node_id == local_node_id {
                NodeStatus::Online
            } else {
                let age = now_ts.saturating_sub(last_seen);
                if age > NODE_OFFLINE_SECS {
                    NodeStatus::Offline
                } else if age > NODE_DEGRADED_SECS {
                    NodeStatus::Degraded
                } else {
                    str_to_node_status(&stored_status)
                }
            };
            Ok(NodeSummary {
                node_id,
                hostname: row.get(1)?,
                ip: row.get(2)?,
                os: row.get(3)?,
                kernel: row.get(4)?,
                arch: row.get(5)?,
                agent_version: row.get(6)?,
                mode: str_to_node_mode(&mode_str),
                status,
                last_seen,
                last_seen_at: row.get(9)?,
                score: row.get::<_, i64>(11)?.clamp(0, 100) as u32,
                active_threats: row.get::<_, i64>(12)?.max(0) as usize,
                rss_kb: row.get::<_, i64>(13)?.max(0) as u64,
                fim_watcher_active: row.get::<_, i64>(14)? != 0,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Retrieve a single node summary by `node_id`.
    pub fn get_node(&self, node_id: &str) -> Result<Option<NodeSummary>> {
        let now_ts = now_unix();
        let all = self.list_nodes(node_id, now_ts)?;
        Ok(all.into_iter().find(|n| n.node_id == node_id))
    }

    /// Persist a metric snapshot and apply automatic TTL pruning.
    pub fn save_metric(&self, snapshot: &MetricSnapshot, retention_hours: u64) -> Result<()> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let raw_json = serde_json::to_string(snapshot)?;
        conn.execute(
            "
            INSERT INTO metrics_history (
                node_id, ts, collected_at, cpu_pct, cpu_user, cpu_sys,
                load_1m, load_5m, load_15m,
                mem_pct, mem_used_mb, mem_total_mb,
                disk_pct, disk_read_kbs, disk_write_kbs,
                net_rx_kbs, net_tx_kbs, raw_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
            ",
            params![
                snapshot.node_id,
                snapshot.timestamp,
                snapshot.collected_at,
                snapshot.cpu.usage_pct,
                snapshot.cpu.user_pct,
                snapshot.cpu.sys_pct,
                snapshot.cpu.load_1m,
                snapshot.cpu.load_5m,
                snapshot.cpu.load_15m,
                snapshot.memory.used_pct,
                snapshot.memory.used_mb as i64,
                snapshot.memory.total_mb as i64,
                snapshot.disk.root_used_pct,
                snapshot.disk.read_kbs,
                snapshot.disk.write_kbs,
                snapshot.network.rx_kbs,
                snapshot.network.tx_kbs,
                raw_json,
            ],
        )?;

        let retention_secs = (retention_hours.max(1) as i64).saturating_mul(3600);
        let cutoff = snapshot.timestamp.saturating_sub(retention_secs);
        conn.execute("DELETE FROM metrics_history WHERE ts < ?1", params![cutoff])?;
        Ok(())
    }

    /// Fetch the most recent metric snapshot for `node_id`.
    pub fn get_latest_metric(&self, node_id: &str) -> Result<Option<MetricSnapshot>> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT raw_json FROM metrics_history WHERE node_id = ?1 ORDER BY ts DESC, id DESC LIMIT 1",
                params![node_id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    /// Query time-series metrics history for `node_id`, downsampling cleanly if exceeding `max_points`.
    pub fn get_metrics_history(
        &self,
        node_id: &str,
        range: &str,
        start_ts: i64,
        end_ts: i64,
        max_points: usize,
    ) -> Result<MetricHistoryResponse> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let mut stmt = conn.prepare(
            "
            SELECT ts, collected_at, cpu_pct, cpu_user, cpu_sys,
                   load_1m, load_5m, load_15m,
                   mem_pct, mem_used_mb, mem_total_mb,
                   disk_pct, disk_read_kbs, disk_write_kbs,
                   net_rx_kbs, net_tx_kbs
            FROM metrics_history
            WHERE node_id = ?1 AND ts >= ?2 AND ts <= ?3
            ORDER BY ts ASC, id ASC
            ",
        )?;

        let mapped = stmt.query_map(params![node_id, start_ts, end_ts], |row| {
            Ok(MetricHistoryPoint {
                ts: row.get(0)?,
                collected_at: row.get(1)?,
                cpu_pct: row.get(2)?,
                cpu_user: row.get(3)?,
                cpu_sys: row.get(4)?,
                load_1m: row.get(5)?,
                load_5m: row.get(6)?,
                load_15m: row.get(7)?,
                mem_pct: row.get(8)?,
                mem_used_mb: row.get::<_, i64>(9)?.max(0) as u64,
                mem_total_mb: row.get::<_, i64>(10)?.max(0) as u64,
                disk_pct: row.get(11)?,
                disk_read_kbs: row.get(12)?,
                disk_write_kbs: row.get(13)?,
                net_rx_kbs: row.get(14)?,
                net_tx_kbs: row.get(15)?,
            })
        })?;

        let mut points = Vec::new();
        for item in mapped {
            points.push(item?);
        }

        let (first_ts, last_ts, total_stored): (Option<i64>, Option<i64>, i64) = conn.query_row(
            "SELECT MIN(ts), MAX(ts), COUNT(*) FROM metrics_history WHERE node_id = ?1",
            params![node_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;

        let cap = max_points.max(2);
        if points.len() > cap {
            let step = points.len() as f64 / cap as f64;
            let mut sampled = Vec::with_capacity(cap + 1);
            let mut idx = 0.0;
            while (idx as usize) < points.len() {
                sampled.push(points[idx as usize].clone());
                idx += step;
            }
            if let (Some(last_sampled), Some(last_orig)) = (sampled.last(), points.last()) {
                if last_sampled.ts != last_orig.ts {
                    sampled.push(last_orig.clone());
                }
            }
            points = sampled;
        }

        Ok(MetricHistoryResponse {
            node_id: node_id.to_string(),
            range: range.to_string(),
            start_ts,
            end_ts,
            points,
            first_ts,
            last_ts,
            total_stored: total_stored.max(0) as usize,
        })
    }

    /// Persist a security scan snapshot and retain at most `MAX_SCANS_PER_NODE` records per node.
    pub fn save_security_scan(&self, scan: &SecurityScanResult) -> Result<()> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let payload_json = serde_json::to_string(scan)?;
        conn.execute(
            "
            INSERT INTO security_scans (
                node_id, ts, scanned_at, score, total_findings,
                critical_count, high_count, payload_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ",
            params![
                scan.node_id,
                scan.timestamp,
                scan.scanned_at,
                scan.score as i64,
                scan.total_findings as i64,
                scan.critical_count as i64,
                scan.high_count as i64,
                payload_json,
            ],
        )?;

        conn.execute(
            "
            DELETE FROM security_scans
            WHERE node_id = ?1
              AND id NOT IN (
                  SELECT id FROM security_scans WHERE node_id = ?1 ORDER BY id DESC LIMIT ?2
              )
            ",
            params![scan.node_id, MAX_SCANS_PER_NODE],
        )?;
        Ok(())
    }

    /// Fetch the most recent security scan result for `node_id`.
    pub fn get_latest_security_scan(&self, node_id: &str) -> Result<Option<SecurityScanResult>> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT payload_json FROM security_scans WHERE node_id = ?1 ORDER BY id DESC LIMIT 1",
                params![node_id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    /// Append an audit log entry with node and remote client address context.
    #[allow(clippy::too_many_arguments)]
    pub fn add_audit_log(
        &self,
        node_id: &str,
        category: &str,
        action_type: &str,
        target: &str,
        status: &str,
        message: &str,
        command: &str,
        remote_addr: &str,
    ) -> Result<AuditEntry> {
        let ts = now_unix();
        let created_at = now_iso();
        let conn = self.conn.lock().expect("storage lock poisoned");
        conn.execute(
            "
            INSERT INTO audit_logs (
                ts, created_at, node_id, category, action_type, target, status, message, command, remote_addr
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ",
            params![
                ts,
                created_at,
                node_id,
                category,
                action_type,
                target,
                status,
                message,
                command,
                remote_addr,
            ],
        )?;
        let id = conn.last_insert_rowid();

        // Prune very old audit rows so SQLite stays compact over long uptimes.
        conn.execute(
            "
            DELETE FROM audit_logs
            WHERE id NOT IN (SELECT id FROM audit_logs ORDER BY id DESC LIMIT ?1)
            ",
            params![MAX_AUDIT_LOGS],
        )?;

        Ok(AuditEntry {
            id,
            ts,
            created_at,
            node_id: node_id.to_string(),
            category: category.to_string(),
            action_type: action_type.to_string(),
            target: target.to_string(),
            status: status.to_string(),
            message: message.to_string(),
            command: command.to_string(),
            remote_addr: remote_addr.to_string(),
        })
    }

    /// List audit log entries optionally filtered by `node_id` and `category`.
    pub fn list_audit_logs(
        &self,
        node_id: Option<&str>,
        category: Option<&str>,
        limit: usize,
    ) -> Result<Vec<AuditEntry>> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let capped = limit.clamp(1, 500) as i64;
        let filter_node = node_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");
        let filter_cat = category
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "all");

        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<AuditEntry> {
            Ok(AuditEntry {
                id: row.get(0)?,
                ts: row.get(1)?,
                created_at: row.get(2)?,
                node_id: row.get(3)?,
                category: row.get(4)?,
                action_type: row.get(5)?,
                target: row.get(6)?,
                status: row.get(7)?,
                message: row.get(8)?,
                command: row.get(9)?,
                remote_addr: row.get(10)?,
            })
        };

        let mut out = Vec::new();
        match (filter_node, filter_cat) {
            (Some(nid), Some(cat)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, ts, created_at, node_id, category, action_type, target, status, message, command, remote_addr
                     FROM audit_logs WHERE node_id = ?1 AND category = ?2 ORDER BY id DESC LIMIT ?3",
                )?;
                for row in stmt.query_map(params![nid, cat, capped], map_row)? {
                    out.push(row?);
                }
            }
            (Some(nid), None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, ts, created_at, node_id, category, action_type, target, status, message, command, remote_addr
                     FROM audit_logs WHERE node_id = ?1 ORDER BY id DESC LIMIT ?2",
                )?;
                for row in stmt.query_map(params![nid, capped], map_row)? {
                    out.push(row?);
                }
            }
            (None, Some(cat)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, ts, created_at, node_id, category, action_type, target, status, message, command, remote_addr
                     FROM audit_logs WHERE category = ?1 ORDER BY id DESC LIMIT ?2",
                )?;
                for row in stmt.query_map(params![cat, capped], map_row)? {
                    out.push(row?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, ts, created_at, node_id, category, action_type, target, status, message, command, remote_addr
                     FROM audit_logs ORDER BY id DESC LIMIT ?1",
                )?;
                for row in stmt.query_map(params![capped], map_row)? {
                    out.push(row?);
                }
            }
        }
        Ok(out)
    }

    /// Read persisted threshold settings, falling back to configured defaults.
    pub fn get_thresholds(&self) -> Result<ThresholdConfig> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'thresholds'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(self.default_thresholds.clone()),
        }
    }

    /// Validate (`warn < crit`) and persist threshold settings.
    pub fn save_thresholds(&self, thresholds: &ThresholdConfig) -> Result<ThresholdConfig> {
        thresholds
            .validate()
            .map_err(|e| anyhow::anyhow!(e.to_string()))?;
        let conn = self.conn.lock().expect("storage lock poisoned");
        let json = serde_json::to_string(thresholds)?;
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value_json, updated_at) VALUES ('thresholds', ?1, ?2)",
            params![json, now_iso()],
        )?;
        Ok(thresholds.clone())
    }

    /// Read persisted Webhook targets.
    pub fn get_webhooks(&self) -> Result<Vec<WebhookTarget>> {
        let conn = self.conn.lock().expect("storage lock poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'webhooks'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(serde_json::from_str(&json)?),
            None => Ok(Vec::new()),
        }
    }

    /// Validate and persist Webhook targets.
    pub fn save_webhooks(&self, webhooks: &[WebhookTarget]) -> Result<Vec<WebhookTarget>> {
        for wh in webhooks {
            if wh.id.trim().is_empty() {
                anyhow::bail!("Webhook 通道 ID 不能为空");
            }
            if wh.name.trim().is_empty() {
                anyhow::bail!("Webhook 通道名称不能为空");
            }
            let url = wh.url.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                anyhow::bail!("Webhook URL 必须以 http:// 或 https:// 开头: {}", wh.name);
            }
            if wh.cooldown_sec > 86_400 {
                anyhow::bail!("冷却时间不能超过 86400 秒");
            }
        }
        let conn = self.conn.lock().expect("storage lock poisoned");
        let json = serde_json::to_string(webhooks)?;
        conn.execute(
            "INSERT OR REPLACE INTO settings(key, value_json, updated_at) VALUES ('webhooks', ?1, ?2)",
            params![json, now_iso()],
        )?;
        Ok(webhooks.to_vec())
    }
}

fn node_mode_to_str(mode: NodeMode) -> &'static str {
    match mode {
        NodeMode::Hub => "hub",
        NodeMode::Agent => "agent",
        NodeMode::Standalone => "standalone",
    }
}

fn str_to_node_mode(s: &str) -> NodeMode {
    match s {
        "agent" => NodeMode::Agent,
        "standalone" => NodeMode::Standalone,
        _ => NodeMode::Hub,
    }
}

fn node_status_to_str(status: NodeStatus) -> &'static str {
    match status {
        NodeStatus::Online => "online",
        NodeStatus::Degraded => "degraded",
        NodeStatus::Offline => "offline",
    }
}

fn str_to_node_status(s: &str) -> NodeStatus {
    match s {
        "degraded" => NodeStatus::Degraded,
        "offline" => NodeStatus::Offline,
        _ => NodeStatus::Online,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hostlens_core::{
        CpuMetrics, DiskMetrics, HostInfo, MemoryMetrics, NetworkMetrics, ProcessSummary, Severity,
        WebhookChannel,
    };
    use tempfile::tempdir;

    fn sample_metric(node_id: &str, ts: i64, cpu_pct: f64) -> MetricSnapshot {
        MetricSnapshot {
            node_id: node_id.to_string(),
            collected_at: "2026-01-01T00:00:00Z".to_string(),
            timestamp: ts,
            duration_ms: 3,
            engine: "hostlens-rs/procfs".to_string(),
            collector_rss_kb: 8192,
            fim_watcher_active: true,
            host: HostInfo {
                hostname: format!("host-{node_id}"),
                ip: "127.0.0.1".to_string(),
                os: "Linux".to_string(),
                kernel: "6.0".to_string(),
                arch: "x86_64".to_string(),
                uptime_sec: 1000,
            },
            cpu: CpuMetrics {
                usage_pct: cpu_pct,
                user_pct: cpu_pct * 0.7,
                sys_pct: cpu_pct * 0.3,
                iowait_pct: 0.1,
                cores: 4,
                model: "Generic CPU".to_string(),
                load_1m: 0.5,
                load_5m: 0.4,
                load_15m: 0.3,
            },
            memory: MemoryMetrics {
                total_mb: 4096,
                used_mb: 1024,
                avail_mb: 3072,
                used_pct: 25.0,
                swap_total_mb: 0,
                swap_used_mb: 0,
                swap_pct: 0.0,
            },
            disk: DiskMetrics {
                root_total_gb: 50.0,
                root_used_gb: 15.0,
                root_avail_gb: 35.0,
                root_used_pct: 30.0,
                read_kbs: 10.0,
                write_kbs: 20.0,
                partitions: Vec::new(),
            },
            network: NetworkMetrics {
                rx_kbs: 12.5,
                tx_kbs: 5.5,
            },
            processes: ProcessSummary {
                total: 100,
                running: 2,
                sleeping: 98,
                stopped: 0,
                zombie: 0,
            },
            services: Vec::new(),
            hosted_endpoints: Vec::new(),
            top_processes: Vec::new(),
            top_mem_processes: Vec::new(),
            listening_ports: Vec::new(),
            threshold_alerts: Vec::new(),
        }
    }

    #[test]
    fn wal_db_handles_multinode_metrics_ttl_and_downsampling() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("hostlens.db");
        let store =
            StorageManager::open(&db_path, ThresholdConfig::default(), &[]).expect("open WAL db");

        // Verify WAL mode is active on disk database
        {
            let conn = store.conn.lock().unwrap();
            let mode: String = conn
                .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
                .unwrap();
            assert_eq!(mode.to_lowercase(), "wal");
        }

        // Insert old point (will be pruned by 1-hour retention) + fresh points for two nodes
        store
            .save_metric(&sample_metric("local", 1_000, 10.0), 1)
            .unwrap();
        for i in 0..30 {
            store
                .save_metric(&sample_metric("local", 10_000 + i * 10, 20.0 + i as f64), 1)
                .unwrap();
        }
        store
            .save_metric(&sample_metric("edge-01", 10_250, 55.0), 1)
            .unwrap();

        let hist_local = store
            .get_metrics_history("local", "1h", 0, 20_000, 10)
            .unwrap();
        // Old ts=1000 pruned; 30 remaining downsampled to <= 11 points
        assert_eq!(hist_local.total_stored, 30);
        assert!(hist_local.points.len() <= 11);
        assert_eq!(hist_local.points.last().unwrap().ts, 10_290);

        let hist_edge = store
            .get_metrics_history("edge-01", "1h", 0, 20_000, 240)
            .unwrap();
        assert_eq!(hist_edge.total_stored, 1);
        assert_eq!(hist_edge.points[0].cpu_pct, 55.0);
    }

    #[test]
    fn nodes_status_transitions_and_settings_validation() {
        let store = StorageManager::open_in_memory(ThresholdConfig::default(), &[]).unwrap();

        let local = NodeSummary {
            node_id: "local".into(),
            hostname: "hub-host".into(),
            ip: "127.0.0.1".into(),
            os: "Linux".into(),
            kernel: "5.15".into(),
            arch: "x86_64".into(),
            agent_version: "2.0.0".into(),
            mode: NodeMode::Hub,
            status: NodeStatus::Online,
            last_seen: 1000,
            last_seen_at: "2026-01-01T00:00:00Z".into(),
            score: 100,
            active_threats: 0,
            rss_kb: 8000,
            fim_watcher_active: true,
        };
        let edge_stale = NodeSummary {
            node_id: "edge-stale".into(),
            last_seen: 1000,
            mode: NodeMode::Agent,
            ..local.clone()
        };
        let edge_dead = NodeSummary {
            node_id: "edge-dead".into(),
            last_seen: 500,
            mode: NodeMode::Agent,
            ..local.clone()
        };
        store.upsert_node(&edge_stale).unwrap();
        store.upsert_node(&edge_dead).unwrap();
        store.upsert_node(&local).unwrap();

        let nodes = store.list_nodes("local", 1150).unwrap();
        assert_eq!(nodes[0].node_id, "local");
        assert_eq!(nodes[0].status, NodeStatus::Online);
        let stale = nodes.iter().find(|n| n.node_id == "edge-stale").unwrap();
        assert_eq!(stale.status, NodeStatus::Degraded);
        let dead = nodes.iter().find(|n| n.node_id == "edge-dead").unwrap();
        assert_eq!(dead.status, NodeStatus::Offline);

        // Threshold validation rejects warn >= crit
        let bad = ThresholdConfig {
            cpu_warn: 90.0,
            cpu_crit: 80.0,
            ..ThresholdConfig::default()
        };
        assert!(store.save_thresholds(&bad).is_err());

        // Webhook CRUD & validation
        let good_wh = WebhookTarget {
            id: "wh-1".into(),
            name: "Ops".into(),
            channel: WebhookChannel::Feishu,
            url: "https://open.feishu.cn/open-apis/bot/v2/hook/test".into(),
            enabled: true,
            min_severity: Severity::High,
            cooldown_sec: 300,
            secret: None,
            chat_id: None,
        };
        store.save_webhooks(std::slice::from_ref(&good_wh)).unwrap();
        assert_eq!(store.get_webhooks().unwrap().len(), 1);

        let bad_wh = WebhookTarget {
            url: "ftp://invalid".into(),
            ..good_wh
        };
        assert!(store.save_webhooks(&[bad_wh]).is_err());
    }
}
