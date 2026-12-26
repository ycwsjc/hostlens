use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, SecondsFormat, Utc};
use hostlens_core::{
    models::{now_iso, now_unix},
    AgentIngestPayload, FimRealtimeEvent, HostLensConfig, MetricSnapshot, NodeMode, NodeStatus,
    NodeSummary, RealtimeEvent, RuleEngine, SecurityScanResult, Severity,
};
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::engine_bridge::HostEngine;
use crate::storage::{StorageManager, MAX_MANAGED_NODES};
use crate::webhooks::{WebhookAlert, WebhookDispatcher};

const SSE_CHANNEL_CAPACITY: usize = 128;
pub const SSE_TICKET_TTL_SECS: u64 = 30;
const MAX_ACTIVE_SSE_TICKETS: usize = 1024;
pub const AUTH_RATE_LIMIT_WINDOW_SECS: u64 = 60;
pub const AUTH_RATE_LIMIT_MAX_FAILURES: usize = 10;
const MAX_TRACKED_AUTH_IPS: usize = 4096;

/// Typed errors for remote Agent ingestion so HTTP handlers can return exact status codes.
#[derive(Debug)]
pub enum IngestError {
    InvalidNodeId(String),
    NodeLimitReached(usize),
    Storage(anyhow::Error),
}

impl std::fmt::Display for IngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidNodeId(msg) => write!(f, "{msg}"),
            Self::NodeLimitReached(cap) => {
                write!(f, "已达到 Hub 最大纳管节点数上限 ({cap})，拒绝接入新节点")
            }
            Self::Storage(err) => write!(f, "{err}"),
        }
    }
}

impl From<anyhow::Error> for IngestError {
    fn from(err: anyhow::Error) -> Self {
        Self::Storage(err)
    }
}

/// Strict validation of `node_id` matching `^[a-zA-Z0-9._-]{1,64}$` (and rejecting `.` / `..`).
pub fn is_valid_node_id(node_id: &str) -> bool {
    let len = node_id.len();
    (1..=64).contains(&len)
        && node_id != "."
        && node_id != ".."
        && node_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// In-memory store for short-lived, single-use SSE stream tickets (30s TTL, bounded size).
pub struct SseTicketStore {
    tickets: Mutex<HashMap<String, Instant>>,
    ttl: Duration,
    max_entries: usize,
}

impl Default for SseTicketStore {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(SSE_TICKET_TTL_SECS),
            MAX_ACTIVE_SSE_TICKETS,
        )
    }
}

impl SseTicketStore {
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            tickets: Mutex::new(HashMap::new()),
            ttl,
            max_entries,
        }
    }

    /// Issue a fresh 256-bit cryptographically random hex ticket valid for `self.ttl`.
    pub fn issue(&self) -> Result<String, String> {
        let mut raw = [0u8; 32];
        getrandom::getrandom(&mut raw)
            .map_err(|e| format!("系统随机熵源不可用，无法签发 SSE 票据: {e}"))?;
        let ticket = hex::encode(raw);
        let now = Instant::now();

        let mut map = self.tickets.lock().expect("sse ticket lock poisoned");
        map.retain(|_, exp| *exp > now);
        if map.len() >= self.max_entries {
            return Err("活跃 SSE 票据数量达到上限，请稍后重试".to_string());
        }
        map.insert(ticket.clone(), now + self.ttl);
        Ok(ticket)
    }

    /// Consume a ticket at most once. Returns `true` only if present and not expired.
    pub fn consume(&self, ticket: &str) -> bool {
        if ticket.is_empty() || ticket.len() > 128 {
            return false;
        }
        let now = Instant::now();
        let mut map = self.tickets.lock().expect("sse ticket lock poisoned");
        map.retain(|_, exp| *exp > now);
        map.remove(ticket).is_some()
    }
}

/// Sliding-window per-client-IP authentication failure rate limiter
/// (10 failures within 60s -> HTTP 429 with `Retry-After`).
pub struct AuthRateLimiter {
    failures: Mutex<HashMap<String, VecDeque<Instant>>>,
    window: Duration,
    max_failures: usize,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(AUTH_RATE_LIMIT_WINDOW_SECS),
            AUTH_RATE_LIMIT_MAX_FAILURES,
        )
    }
}

impl AuthRateLimiter {
    pub fn new(window: Duration, max_failures: usize) -> Self {
        Self {
            failures: Mutex::new(HashMap::new()),
            window,
            max_failures,
        }
    }

    /// Check whether `ip` is currently rate-limited; if so, return `Some(retry_after_secs)`.
    pub fn check_blocked(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        let mut map = self
            .failures
            .lock()
            .expect("auth rate limiter lock poisoned");
        let queue = map.get_mut(ip)?;
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.is_empty() {
            map.remove(ip);
            return None;
        }
        if queue.len() >= self.max_failures {
            let oldest = *queue.front().unwrap();
            let remaining = self
                .window
                .saturating_sub(now.duration_since(oldest))
                .as_secs()
                .max(1);
            return Some(remaining);
        }
        None
    }

    /// Record an authentication failure for `ip`. Returns `Some(retry_after_secs)` if the IP
    /// has now reached the rate-limit threshold.
    pub fn record_failure(&self, ip: &str) -> Option<u64> {
        let now = Instant::now();
        let mut map = self
            .failures
            .lock()
            .expect("auth rate limiter lock poisoned");
        if map.len() >= MAX_TRACKED_AUTH_IPS && !map.contains_key(ip) {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= self.window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            // If still over cap under heavy distributed attack, drop an arbitrary stale bucket.
            if map.len() >= MAX_TRACKED_AUTH_IPS {
                if let Some(first_key) = map.keys().next().cloned() {
                    map.remove(&first_key);
                }
            }
        }

        let queue = map.entry(ip.to_string()).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        queue.push_back(now);
        if queue.len() >= self.max_failures {
            let oldest = *queue.front().unwrap();
            let remaining = self
                .window
                .saturating_sub(now.duration_since(oldest))
                .as_secs()
                .max(1);
            return Some(remaining);
        }
        None
    }
}

/// Shared application state for the HostLens Hub Axum server and background workers.
pub struct AppState {
    pub config: HostLensConfig,
    pub storage: Arc<StorageManager>,
    pub rules: Arc<RwLock<RuleEngine>>,
    pub engine: Arc<dyn HostEngine>,
    pub webhooks: Arc<WebhookDispatcher>,
    pub sse_tickets: SseTicketStore,
    pub auth_limiter: AuthRateLimiter,
    pub event_tx: broadcast::Sender<RealtimeEvent>,
    pub started_at: DateTime<Utc>,
    pub started_instant: Instant,
    pub fim_watcher_active: Arc<AtomicBool>,
    pub fim_watched_count: Arc<AtomicUsize>,
    latest_local_metric: RwLock<Option<MetricSnapshot>>,
    latest_local_scan: RwLock<Option<SecurityScanResult>>,
    last_finding_sig: Mutex<Option<String>>,
}

impl AppState {
    pub fn new(
        config: HostLensConfig,
        storage: Arc<StorageManager>,
        rules: Arc<RwLock<RuleEngine>>,
        engine: Arc<dyn HostEngine>,
    ) -> Arc<Self> {
        let (event_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        let allow_private_webhooks = config.allow_private_webhooks;
        Arc::new(Self {
            config,
            storage,
            rules,
            engine,
            webhooks: Arc::new(WebhookDispatcher::with_allow_private(
                allow_private_webhooks,
            )),
            sse_tickets: SseTicketStore::default(),
            auth_limiter: AuthRateLimiter::default(),
            event_tx,
            started_at: Utc::now(),
            started_instant: Instant::now(),
            fim_watcher_active: Arc::new(AtomicBool::new(false)),
            fim_watched_count: Arc::new(AtomicUsize::new(0)),
            latest_local_metric: RwLock::new(None),
            latest_local_scan: RwLock::new(None),
            last_finding_sig: Mutex::new(None),
        })
    }

    pub fn local_node_id(&self) -> &str {
        &self.config.node_id
    }

    pub fn is_local_node(&self, node_id: &str) -> bool {
        node_id.is_empty() || node_id == self.config.node_id
    }

    pub fn resolve_node_id(&self, requested: Option<&str>) -> String {
        requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.config.node_id)
            .to_string()
    }

    pub fn started_at_iso(&self) -> String {
        self.started_at.to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    pub fn uptime_sec(&self) -> u64 {
        self.started_instant.elapsed().as_secs()
    }

    pub fn self_rss_kb(&self) -> u64 {
        self.engine.self_rss_kb()
    }

    pub fn fim_active(&self) -> bool {
        self.fim_watcher_active.load(Ordering::Relaxed)
    }

    pub fn fim_watched_count(&self) -> usize {
        self.fim_watched_count.load(Ordering::Relaxed)
    }

    pub fn broadcast(&self, event: RealtimeEvent) {
        let _ = self.event_tx.send(event);
    }

    /// Collect a fresh local metrics snapshot, persist to SQLite WAL, update local node summary,
    /// and broadcast `metrics_update` + `node_update` via SSE.
    pub fn collect_local_metrics(&self) -> MetricSnapshot {
        let thresholds = self
            .storage
            .get_thresholds()
            .unwrap_or_else(|_| self.config.thresholds.clone());
        let fim_active = self.fim_active();
        let mut snap = self
            .engine
            .collect_metrics(&self.config, &thresholds, fim_active);
        snap.node_id = self.config.node_id.clone();
        snap.fim_watcher_active = fim_active;
        if snap.collector_rss_kb == 0 {
            snap.collector_rss_kb = self.self_rss_kb();
        }
        snap.threshold_alerts = snap.evaluate_thresholds(&thresholds);

        if let Err(err) = self
            .storage
            .save_metric(&snap, self.config.metrics_retention_hours)
        {
            warn!(error = %err, "failed to persist local metric snapshot");
        }

        let (score, threats) = self
            .latest_local_scan
            .read()
            .expect("scan lock poisoned")
            .as_ref()
            .map(|s| (s.score, s.total_findings))
            .unwrap_or((100, 0));

        let node_summary = NodeSummary {
            node_id: self.config.node_id.clone(),
            hostname: snap.host.hostname.clone(),
            ip: snap.host.ip.clone(),
            os: snap.host.os.clone(),
            kernel: snap.host.kernel.clone(),
            arch: snap.host.arch.clone(),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            mode: NodeMode::Hub,
            status: NodeStatus::Online,
            last_seen: snap.timestamp,
            last_seen_at: snap.collected_at.clone(),
            score,
            active_threats: threats,
            rss_kb: snap.collector_rss_kb,
            fim_watcher_active: fim_active,
        };
        if let Err(err) = self.storage.upsert_node(&node_summary) {
            warn!(error = %err, "failed to upsert local node summary");
        }

        *self
            .latest_local_metric
            .write()
            .expect("metric lock poisoned") = Some(snap.clone());

        self.broadcast(RealtimeEvent::MetricsUpdate(Box::new(snap.clone())));
        self.broadcast(RealtimeEvent::NodeUpdate(node_summary));
        snap
    }

    /// Return cached/stored latest metrics for `node_id`, collecting locally if missing or forced.
    pub fn get_metrics(&self, node_id: &str, force_refresh: bool) -> Option<MetricSnapshot> {
        if self.is_local_node(node_id) {
            if force_refresh {
                return Some(self.collect_local_metrics());
            }
            if let Some(cached) = self
                .latest_local_metric
                .read()
                .expect("metric lock poisoned")
                .clone()
            {
                return Some(cached);
            }
            if let Ok(Some(stored)) = self.storage.get_latest_metric(self.local_node_id()) {
                *self
                    .latest_local_metric
                    .write()
                    .expect("metric lock poisoned") = Some(stored.clone());
                return Some(stored);
            }
            return Some(self.collect_local_metrics());
        }

        self.storage.get_latest_metric(node_id).ok().flatten()
    }

    /// Run a full 6-module local security scan, persist results, record state transitions,
    /// broadcast via SSE, and dispatch multi-channel Webhook alerts on threats.
    pub fn run_local_security_scan(&self, trigger: &str) -> SecurityScanResult {
        // Hot-reload YAML rules automatically if modified on disk.
        if let Ok(mut guard) = self.rules.write() {
            if let Err(err) = guard.reload_if_changed() {
                warn!(error = %err, "automatic YAML rule hot-reload check failed");
            }
        }

        let rules_snapshot = self.rules.read().expect("rules lock poisoned").clone();
        let thresholds = self
            .storage
            .get_thresholds()
            .unwrap_or_else(|_| self.config.thresholds.clone());

        let mut scan =
            self.engine
                .run_security_scan(&self.config, &rules_snapshot, &thresholds, trigger);
        scan.node_id = self.config.node_id.clone();

        let sig = compute_finding_signature(&scan);
        let changed = {
            let mut last = self
                .last_finding_sig
                .lock()
                .expect("finding sig lock poisoned");
            let is_changed = last.as_deref().is_some_and(|prev| prev != sig);
            *last = Some(sig);
            is_changed
        };

        *self.latest_local_scan.write().expect("scan lock poisoned") = Some(scan.clone());

        let should_persist = trigger != "sentinel"
            || changed
            || self
                .storage
                .get_latest_security_scan(self.local_node_id())
                .ok()
                .flatten()
                .is_none();
        if should_persist {
            if let Err(err) = self.storage.save_security_scan(&scan) {
                warn!(error = %err, "failed to persist security scan");
            }
        }

        let _ = self.storage.update_node_security(
            self.local_node_id(),
            scan.score,
            scan.total_findings,
        );

        if changed {
            if scan.total_findings > 0 {
                let _ = self.storage.add_audit_log(
                    self.local_node_id(),
                    "alert",
                    "sentinel_alert",
                    "host",
                    "alert",
                    &format!(
                        "主机安全状态变更：当前评分 {}，活跃风险 {} 项（严重 {} / 高危 {}）",
                        scan.score, scan.total_findings, scan.critical_count, scan.high_count
                    ),
                    &format!("hostlens-engine::scan({trigger})"),
                    "local",
                );
            } else {
                let _ = self.storage.add_audit_log(
                    self.local_node_id(),
                    "alert",
                    "sentinel_recovered",
                    "host",
                    "ok",
                    "主机安全巡检确认风险已清零，安全评分恢复至 100 分",
                    &format!("hostlens-engine::scan({trigger})"),
                    "local",
                );
            }
        }

        if scan.total_findings > 0 && (trigger != "sentinel" || changed) {
            self.dispatch_scan_webhooks(&scan);
        }

        if trigger != "sentinel" || changed {
            self.broadcast(RealtimeEvent::SecurityUpdate(Box::new(scan.clone())));
            if let Ok(Some(node)) = self.storage.get_node(self.local_node_id()) {
                self.broadcast(RealtimeEvent::NodeUpdate(node));
            }
        }

        scan
    }

    /// Fetch latest security scan for `node_id`, running a fresh scan locally if none exists yet.
    pub fn get_security_scan(&self, node_id: &str) -> Option<SecurityScanResult> {
        if self.is_local_node(node_id) {
            if let Some(cached) = self
                .latest_local_scan
                .read()
                .expect("scan lock poisoned")
                .clone()
            {
                return Some(cached);
            }
            if let Ok(Some(stored)) = self.storage.get_latest_security_scan(self.local_node_id()) {
                *self.latest_local_scan.write().expect("scan lock poisoned") = Some(stored.clone());
                return Some(stored);
            }
            return Some(self.run_local_security_scan("init"));
        }

        self.storage
            .get_latest_security_scan(node_id)
            .ok()
            .flatten()
    }

    /// Process a real-time `inotify` FIM alert (from local watcher or remote Agent ingest).
    pub fn handle_fim_event(&self, mut event: FimRealtimeEvent, remote_addr: &str) {
        if event.node_id.trim().is_empty() {
            event.node_id = self.config.node_id.clone();
        }
        let _ = self.storage.add_audit_log(
            &event.node_id,
            "fim",
            "inotify_fim_alert",
            &event.path,
            "alert",
            &format!(
                "inotify 实时捕获文件异常 [{}]：{}（检测耗时 {} ms）",
                event.event_kind, event.path, event.latency_ms
            ),
            "linux::inotify",
            remote_addr,
        );

        self.broadcast(RealtimeEvent::FimRealtimeAlert(event.clone()));

        let hostname = self
            .storage
            .get_node(&event.node_id)
            .ok()
            .flatten()
            .map(|n| n.hostname)
            .unwrap_or_else(|| event.node_id.clone());

        if let Ok(targets) = self.storage.get_webhooks() {
            let alert = WebhookAlert {
                dedup_key: format!("fim:{}:{}", event.node_id, event.path),
                node_id: event.node_id.clone(),
                hostname,
                title: format!("实时文件篡改告警：{}", event.path),
                severity: event.severity,
                summary: event.message.clone(),
                details: vec![
                    ("事件类型".to_string(), event.event_kind.clone()),
                    (
                        "内核响应耗时".to_string(),
                        format!("{} ms", event.latency_ms),
                    ),
                    (
                        "当前哈希".to_string(),
                        event.actual_hash.clone().unwrap_or_else(|| "-".to_string()),
                    ),
                ],
                timestamp: event.detected_at.clone(),
            };
            self.webhooks.dispatch_async(targets, alert);
        }
    }

    /// Ingest a telemetry & security bundle reported by a remote `hostlens agent`.
    pub fn ingest_remote_agent(
        &self,
        mut payload: AgentIngestPayload,
        remote_addr: &str,
    ) -> Result<NodeSummary, IngestError> {
        let node_id = payload.node.node_id.clone();
        if !is_valid_node_id(&node_id) {
            return Err(IngestError::InvalidNodeId(
                "node_id 格式非法，仅允许 ^[a-zA-Z0-9._-]{1,64}$".to_string(),
            ));
        }

        payload.node.last_seen = now_unix();
        payload.node.last_seen_at = now_iso();
        payload.node.status = NodeStatus::Online;
        if payload.node.mode == NodeMode::Hub && node_id != self.config.node_id {
            payload.node.mode = NodeMode::Agent;
        }
        if let Some(ref scan) = payload.security {
            payload.node.score = scan.score;
            payload.node.active_threats = scan.total_findings;
        }
        if let Some(ref metric) = payload.metrics {
            if payload.node.rss_kb == 0 {
                payload.node.rss_kb = metric.collector_rss_kb;
            }
        }

        let is_new_node = match self
            .storage
            .upsert_node_capped(&payload.node, MAX_MANAGED_NODES)?
        {
            Ok(is_new) => is_new,
            Err(cap) => return Err(IngestError::NodeLimitReached(cap)),
        };

        if is_new_node {
            let _ = self.storage.add_audit_log(
                &node_id,
                "node",
                "agent_register",
                &node_id,
                "ok",
                &format!(
                    "远程节点 {} ({} / {}) 已接入 Hub 中心",
                    node_id, payload.node.hostname, payload.node.ip
                ),
                "POST /api/nodes/ingest",
                remote_addr,
            );
        }

        if let Some(mut metric) = payload.metrics {
            metric.node_id = node_id.clone();
            let thresholds = self
                .storage
                .get_thresholds()
                .unwrap_or_else(|_| self.config.thresholds.clone());
            metric.threshold_alerts = metric.evaluate_thresholds(&thresholds);
            self.storage
                .save_metric(&metric, self.config.metrics_retention_hours)?;
            self.broadcast(RealtimeEvent::MetricsUpdate(Box::new(metric)));
        }

        if let Some(mut scan) = payload.security {
            scan.node_id = node_id.clone();
            self.storage.save_security_scan(&scan)?;
            self.broadcast(RealtimeEvent::SecurityUpdate(Box::new(scan.clone())));
            if scan.total_findings > 0 {
                self.dispatch_scan_webhooks(&scan);
            }
        }

        for mut fim in payload.fim_events {
            fim.node_id = node_id.clone();
            self.handle_fim_event(fim, remote_addr);
        }

        self.broadcast(RealtimeEvent::NodeUpdate(payload.node.clone()));
        Ok(payload.node)
    }

    fn dispatch_scan_webhooks(&self, scan: &SecurityScanResult) {
        let Ok(targets) = self.storage.get_webhooks() else {
            return;
        };
        if targets.is_empty() {
            return;
        }

        let max_severity = if scan.critical_count > 0 {
            Severity::Critical
        } else if scan.high_count > 0 {
            Severity::High
        } else {
            Severity::Medium
        };

        let hostname = self
            .storage
            .get_node(&scan.node_id)
            .ok()
            .flatten()
            .map(|n| n.hostname)
            .unwrap_or_else(|| scan.node_id.clone());

        let mut details = vec![
            ("安全评分".to_string(), format!("{} / 100", scan.score)),
            (
                "活跃风险".to_string(),
                format!(
                    "{} 项（严重 {} / 高危 {}）",
                    scan.total_findings, scan.critical_count, scan.high_count
                ),
            ),
            ("扫描耗时".to_string(), format!("{} ms", scan.duration_ms)),
        ];

        for det in &scan.detectors {
            if !det.findings.is_empty() {
                details.push((det.title.clone(), det.summary.clone()));
            }
        }

        let alert = WebhookAlert {
            dedup_key: format!("scan:{}:{}", scan.node_id, compute_finding_signature(scan)),
            node_id: scan.node_id.clone(),
            hostname,
            title: format!("发现 {} 项主机安全风险", scan.total_findings),
            severity: max_severity,
            summary: format!(
                "节点 {} 安全评分降至 {} 分，共检出 {} 项异常（严重 {}，高危 {}）",
                scan.node_id, scan.score, scan.total_findings, scan.critical_count, scan.high_count
            ),
            details,
            timestamp: scan.scanned_at.clone(),
        };

        self.webhooks.dispatch_async(targets, alert);
    }

    /// Spawn background metric collector, sentinel security scanner, and Linux `inotify` FIM watcher.
    pub fn start_background_tasks(self: &Arc<Self>) {
        // 1. Start inotify FIM real-time watcher first so metrics report live watcher status.
        if self.config.enable_inotify_fim {
            let handle = self.engine.start_fim_watcher(&self.config);
            self.fim_watcher_active
                .store(handle.active, Ordering::Relaxed);
            self.fim_watched_count
                .store(handle.watched_count, Ordering::Relaxed);
            if let Some(mut rx) = handle.receiver {
                let state = Arc::clone(self);
                info!(
                    watched = handle.watched_count,
                    "Linux inotify real-time FIM watcher started"
                );
                tokio::spawn(async move {
                    loop {
                        match rx.recv().await {
                            Ok(ev) => {
                                let st = Arc::clone(&state);
                                let _ = tokio::task::spawn_blocking(move || {
                                    st.handle_fim_event(ev, "local");
                                })
                                .await;
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                });
            }
        }

        // 2. Initial warm-up collection and scan in background immediately on startup.
        {
            let state = Arc::clone(self);
            let interval_secs = self.config.metrics_interval_sec.max(2);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                loop {
                    ticker.tick().await;
                    let st = Arc::clone(&state);
                    let _ = tokio::task::spawn_blocking(move || {
                        st.collect_local_metrics();
                    })
                    .await;
                }
            });
        }

        // 3. Periodic background HIDS sentinel scan.
        {
            let state = Arc::clone(self);
            let interval_secs = self.config.security_scan_interval_sec.max(10);
            tokio::spawn(async move {
                // Run an immediate startup scan so `/api/security/latest` is warm right away.
                {
                    let st = Arc::clone(&state);
                    let _ = tokio::task::spawn_blocking(move || {
                        st.run_local_security_scan("init");
                    })
                    .await;
                }
                let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
                ticker.tick().await; // consume initial immediate tick
                loop {
                    ticker.tick().await;
                    let st = Arc::clone(&state);
                    let _ = tokio::task::spawn_blocking(move || {
                        st.run_local_security_scan("sentinel");
                    })
                    .await;
                }
            });
        }
    }
}

fn compute_finding_signature(scan: &SecurityScanResult) -> String {
    let mut ids = Vec::new();
    for det in &scan.detectors {
        for f in &det.findings {
            ids.push(format!("{}:{}", det.detector, f.id));
        }
    }
    ids.sort();
    ids.join("|")
}
