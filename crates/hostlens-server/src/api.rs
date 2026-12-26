use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts, Query, Request, State};
use axum::http::header::{self, HeaderValue};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::stream::{self, Stream};
use hostlens_core::{
    models::{now_iso, now_unix},
    AgentIngestPayload, NodeMode, RealtimeEvent, RemediationRequest, ThresholdConfig,
    WebhookTarget,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::broadcast::error::RecvError;

use crate::embed;
use crate::report;
use crate::state::AppState;

const ALLOWED_REMEDIATION_ACTIONS: &[&str] = &[
    "block_ip",
    "unblock_ip",
    "kill_process",
    "lock_user",
    "remove_backdoor_user",
    "clean_backdoor_sshkey",
    "strip_suid",
    "remove_demo_sudoers",
    "restore_file",
    "accept_baseline",
];

/// Build the complete Axum router with all `/api/*` endpoints, security middleware, and embedded SPA.
pub fn build_router(state: Arc<AppState>) -> Router {
    let api_routes = Router::new()
        .route("/api/health", get(health))
        .route("/api/auth/status", get(auth_status))
        .route("/api/nodes", get(list_nodes))
        .route("/api/nodes/ingest", post(ingest_node))
        .route("/api/metrics/latest", get(latest_metrics))
        .route("/api/metrics/history", get(metrics_history))
        .route("/api/security/latest", get(latest_security))
        .route("/api/security/scan", post(trigger_scan))
        .route("/api/security/remediate", post(remediate))
        .route("/api/rules", get(get_rules))
        .route("/api/rules/reload", post(reload_rules))
        .route(
            "/api/settings/thresholds",
            get(get_thresholds).put(update_thresholds),
        )
        .route(
            "/api/settings/webhooks",
            get(get_webhooks).put(update_webhooks),
        )
        .route("/api/settings/webhooks/test", post(test_webhook))
        .route("/api/audit/logs", get(list_audit_logs))
        .route("/api/report/export", get(export_report))
        .route("/api/events/stream", get(event_stream))
        .route("/api/demo/stress", post(demo_stress))
        .route("/api/demo/simulate", post(demo_simulate))
        .route("/api/demo/cleanup", post(demo_cleanup))
        .fallback(embed::serve_spa)
        .with_state(Arc::clone(&state));

    api_routes.layer(middleware::from_fn_with_state(state, security_middleware))
}

/// Optional client IP extractor that works both behind real TCP listeners and in `oneshot` tests.
struct ClientIp(String);

#[axum::async_trait]
impl<S> FromRequestParts<S> for ClientIp
where
    S: Send + Sync,
{
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(ConnectInfo(addr)) = parts.extensions.get::<ConnectInfo<SocketAddr>>() {
            return Ok(Self(addr.ip().to_string()));
        }
        if let Some(fwd) = parts
            .headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(Self(fwd.to_string()));
        }
        Ok(Self("127.0.0.1".to_string()))
    }
}

/// Unified security middleware:
/// 1. Optional API Token enforcement (`X-API-Token` / `Authorization: Bearer` / `?token=` for SSE).
/// 2. Strict CSRF header (`X-HostLens-Request: 1`) on all write requests (`POST`/`PUT`/`DELETE`),
///    exempting remote Agent ingest requests carrying a valid configured API token.
/// 3. Security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control`).
async fn security_middleware(
    State(state): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().map(str::to_string);
    let is_api = path == "/api" || path.starts_with("/api/");

    if is_api {
        let expected_token = state.config.effective_api_token();
        let provided_token = extract_api_token(
            req.headers(),
            if path == "/api/events/stream" {
                query.as_deref()
            } else {
                None
            },
        );
        let token_valid = match (expected_token, provided_token.as_deref()) {
            (Some(exp), Some(got)) => constant_time_eq(exp.as_bytes(), got.as_bytes()),
            (Some(_), None) => false,
            (None, _) => true,
        };

        let auth_exempt =
            method == Method::GET && (path == "/api/health" || path == "/api/auth/status");

        if expected_token.is_some() && !auth_exempt && !token_valid {
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "ok": false,
                    "error": "缺少或无效的 API Token（请提供 X-API-Token 或 Authorization: Bearer）",
                    "message": "鉴权失败"
                })),
            )
                .into_response();
            apply_security_headers(&mut resp, true);
            return resp;
        }

        let is_write = matches!(method, Method::POST | Method::PUT | Method::DELETE);
        if is_write {
            let has_csrf_header = req
                .headers()
                .get("x-hostlens-request")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.trim() == "1");
            // Remote Agent ingest with a valid configured X-API-Token / Bearer token is exempt from CSRF header.
            let is_token_authed_ingest =
                path == "/api/nodes/ingest" && expected_token.is_some() && token_valid;

            if !has_csrf_header && !is_token_authed_ingest {
                let mut resp = (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "ok": false,
                        "error": "缺少 X-HostLens-Request: 1 安全请求头，写操作已被 CSRF 防护策略拦截",
                        "message": "写操作已被 CSRF 策略拦截"
                    })),
                )
                    .into_response();
                apply_security_headers(&mut resp, true);
                return resp;
            }
        }
    }

    let mut resp = next.run(req).await;
    apply_security_headers(&mut resp, is_api);
    resp
}

fn apply_security_headers(resp: &mut Response, is_api: bool) {
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("SAMEORIGIN"),
    );
    if is_api {
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        );
        let is_sse = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.starts_with("text/event-stream"));
        if is_sse {
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
            headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
        } else {
            headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
    }
}

fn extract_api_token(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    if let Some(val) = headers
        .get("x-api-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(val.to_string());
    }
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if let Some(bearer) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            let trimmed = bearer.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(qs) = query {
        for pair in qs.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "token" && !v.is_empty() {
                    return Some(percent_decode_simple(v));
                }
            }
        }
    }
    None
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn percent_decode_simple(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(s) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(s, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ============================================================================
// Health, Auth & Multi-Node Endpoints
// ============================================================================

async fn health(State(state): State<Arc<AppState>>) -> Json<Value> {
    let rss_kb = state.self_rss_kb();
    let rss_mb = ((rss_kb as f64 / 1024.0) * 100.0).round() / 100.0;
    let fim_active = state.fim_active();
    Json(json!({
        "ok": true,
        "status": "ok",
        "app": "HostLens",
        "version": env!("CARGO_PKG_VERSION"),
        "engine": "hostlens-rs/native",
        "mode": "hub",
        "node_id": state.local_node_id(),
        "rss_kb": rss_kb,
        "rss_mb": rss_mb,
        "uptime_sec": state.uptime_sec(),
        "started_at": state.started_at_iso(),
        "fim_watcher_active": fim_active,
        "inotify_active": fim_active,
        "inotify_watched_count": state.fim_watched_count(),
        "embedded_web": embed::has_embedded_frontend(),
        "auth_required": state.config.effective_api_token().is_some(),
        "timestamp": now_unix(),
    }))
}

async fn auth_status(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Json<Value> {
    let expected = state.config.effective_api_token();
    let auth_required = expected.is_some();
    let authenticated = match expected {
        None => true,
        Some(exp) => extract_api_token(&headers, None)
            .is_some_and(|got| constant_time_eq(exp.as_bytes(), got.as_bytes())),
    };
    Json(json!({
        "auth_required": auth_required,
        "authenticated": authenticated,
    }))
}

async fn list_nodes(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let nodes = state
        .storage
        .list_nodes(state.local_node_id(), now_unix())
        .map_err(internal_err)?;
    let count = nodes.len();
    Ok(Json(json!({
        "nodes": nodes,
        "count": count,
    })))
}

async fn ingest_node(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Json(payload): Json<AgentIngestPayload>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let st = Arc::clone(&state);
    let addr = remote_addr.clone();
    let node = tokio::task::spawn_blocking(move || st.ingest_remote_agent(payload, &addr))
        .await
        .map_err(|e| internal_err(anyhow::anyhow!(e)))?
        .map_err(|e| bad_request(e.to_string()))?;

    Ok(Json(json!({
        "ok": true,
        "node": node,
        "received_at": now_iso(),
    })))
}

// ============================================================================
// Metrics Endpoints
// ============================================================================

#[derive(Debug, Deserialize)]
struct LatestMetricsQuery {
    node_id: Option<String>,
    refresh: Option<String>,
}

async fn latest_metrics(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LatestMetricsQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    let force_refresh = q.refresh.as_deref() == Some("1");
    let st = Arc::clone(&state);
    let nid = node_id.clone();

    let snap = tokio::task::spawn_blocking(move || st.get_metrics(&nid, force_refresh))
        .await
        .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    match snap {
        Some(m) => Ok(Json(
            serde_json::to_value(m).map_err(|e| internal_err(e.into()))?,
        )),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": format!("未找到节点 {} 的性能指标数据", node_id),
                "message": format!("节点 {} 暂无监控指标", node_id),
            })),
        )),
    }
}

#[derive(Debug, Deserialize)]
struct HistoryQuery {
    node_id: Option<String>,
    range: Option<String>,
    start: Option<f64>,
    end: Option<f64>,
}

async fn metrics_history(
    State(state): State<Arc<AppState>>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    let range_key = q.range.as_deref().unwrap_or("1h").to_string();
    let now_ts = now_unix();

    let (mut start_ts, mut end_ts) = match (q.start, q.end) {
        (Some(s), Some(e)) => {
            if !s.is_finite() || !e.is_finite() {
                return Err(bad_request("无效的 start/end 时间戳"));
            }
            (s as i64, e as i64)
        }
        _ => {
            let span: i64 = match range_key.as_str() {
                "15m" => 15 * 60,
                "1h" => 3600,
                "6h" => 6 * 3600,
                "24h" => 24 * 3600,
                "7d" => 7 * 86_400,
                _ => 3600,
            };
            (now_ts - span, now_ts)
        }
    };

    if start_ts > end_ts {
        std::mem::swap(&mut start_ts, &mut end_ts);
    }

    let hist = state
        .storage
        .get_metrics_history(&node_id, &range_key, start_ts, end_ts, 240)
        .map_err(internal_err)?;
    Ok(Json(
        serde_json::to_value(hist).map_err(|e| internal_err(e.into()))?,
    ))
}

// ============================================================================
// Security Detection & Remediation Endpoints
// ============================================================================

#[derive(Debug, Deserialize)]
struct NodeQuery {
    node_id: Option<String>,
}

async fn latest_security(
    State(state): State<Arc<AppState>>,
    Query(q): Query<NodeQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    let st = Arc::clone(&state);
    let nid = node_id.clone();

    let scan = tokio::task::spawn_blocking(move || st.get_security_scan(&nid))
        .await
        .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    match scan {
        Some(s) => Ok(Json(
            serde_json::to_value(s).map_err(|e| internal_err(e.into()))?,
        )),
        None => Err((
            StatusCode::NOT_FOUND,
            Json(json!({
                "ok": false,
                "error": format!("节点 {} 尚无安全体检记录", node_id),
                "message": format!("节点 {} 暂无安全检测数据", node_id),
            })),
        )),
    }
}

async fn trigger_scan(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Query(q): Query<NodeQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    if !state.is_local_node(&node_id) {
        return Err(bad_request(format!(
            "远程节点 {} 由其本地 Agent 周期扫描上报，暂不支持从 Hub 直接下发即时扫描",
            node_id
        )));
    }

    let st = Arc::clone(&state);
    let addr = remote_addr.clone();
    let result = tokio::task::spawn_blocking(move || {
        let res = st.run_local_security_scan("manual");
        let _ = st.storage.add_audit_log(
            st.local_node_id(),
            "scan",
            "full_security_scan",
            "host",
            if res.total_findings == 0 {
                "ok"
            } else {
                "alert"
            },
            &format!(
                "[来源 {}] 执行全量 6 项主机安全体检：安全分 {}，活跃风险 {} 项（耗时 {} ms）",
                addr, res.score, res.total_findings, res.duration_ms
            ),
            "hostlens-engine::scan_all",
            &addr,
        );
        res
    })
    .await
    .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    Ok(Json(
        serde_json::to_value(result).map_err(|e| internal_err(e.into()))?,
    ))
}

async fn remediate(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Query(q): Query<NodeQuery>,
    Json(payload): Json<RemediationRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(payload.node_id.as_deref().or(q.node_id.as_deref()));
    if !state.is_local_node(&node_id) {
        return Err(bad_request(format!(
            "远程节点 {} 的处置操作需在目标主机执行",
            node_id
        )));
    }

    let action = payload.action_type.trim().to_string();
    let target = payload.target.trim().to_string();

    if !ALLOWED_REMEDIATION_ACTIONS.contains(&action.as_str()) {
        return Err(bad_request("不支持的处置动作，已被白名单策略拒绝"));
    }

    if let Err(reason) = validate_remediation_target(&action, &target) {
        let _ = state.storage.add_audit_log(
            state.local_node_id(),
            "remediation",
            &action,
            &target,
            "blocked",
            &format!("[来源 {}] 参数校验拒绝：{}", remote_addr, reason),
            &format!("remediate {} {}", action, target),
            &remote_addr,
        );
        return Err(bad_request(reason));
    }

    let st = Arc::clone(&state);
    let addr = remote_addr.clone();
    let (res, fresh_scan) = tokio::task::spawn_blocking(move || {
        let res = st.engine.remediate(&st.config, &action, &target);
        let _ = st.storage.add_audit_log(
            st.local_node_id(),
            "remediation",
            &action,
            if target.is_empty() { "host" } else { &target },
            if res.ok { "ok" } else { "blocked" },
            &format!("[来源 {}] {}", addr, res.message),
            &res.command,
            &addr,
        );
        let scan = st.run_local_security_scan("post_remediation");
        (res, scan)
    })
    .await
    .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    Ok(Json(json!({
        "ok": res.ok,
        "message": res.message,
        "result": res,
        "scan": fresh_scan,
    })))
}

fn validate_remediation_target(action: &str, target: &str) -> Result<(), String> {
    if target.len() > 256 {
        return Err("目标参数长度超过 256 字节上限".to_string());
    }
    if target.contains("..") || target.contains('\0') {
        return Err("目标参数包含路径穿越序列，已被安全策略拦截".to_string());
    }
    if !target.is_empty()
        && !target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'))
    {
        return Err("目标参数包含非法字符，已被安全策略拦截".to_string());
    }

    match action {
        "block_ip" | "unblock_ip" => {
            target
                .parse::<IpAddr>()
                .map_err(|_| format!("非法 IP 地址格式: {target}"))?;
        }
        "kill_process" => {
            let pid: u32 = target
                .parse()
                .map_err(|_| format!("非法进程 PID: {target}"))?;
            if pid <= 1 || pid == std::process::id() {
                return Err(format!("禁止终止系统关键进程或 HostLens 自身 (PID {pid})"));
            }
        }
        "lock_user" | "remove_backdoor_user" if target.is_empty() || target == "root" => {
            return Err("非法或受保护的系统用户名".to_string());
        }
        "strip_suid" | "restore_file" if !target.starts_with('/') => {
            return Err("文件路径必须为绝对路径".to_string());
        }
        _ => {}
    }

    Ok(())
}

// ============================================================================
// YAML Rules Hot-Reload Endpoints
// ============================================================================

async fn get_rules(State(state): State<Arc<AppState>>) -> Json<Value> {
    let info = state.rules.read().expect("rules lock poisoned").metadata();
    Json(serde_json::to_value(info).unwrap_or_else(|_| json!({})))
}

async fn reload_rules(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let t0 = Instant::now();
    let info = {
        let mut guard = state.rules.write().expect("rules lock poisoned");
        guard
            .force_reload()
            .map_err(|e| bad_request(format!("YAML 规则重载失败: {e}")))?;
        guard.metadata()
    };
    let reload_ms = t0.elapsed().as_millis() as u64;

    let _ = state.storage.add_audit_log(
        state.local_node_id(),
        "config",
        "reload_rules",
        &info.source_path,
        "ok",
        &format!(
            "[来源 {}] 热重载 YAML 规则集 v{} 成功：共 {} 条规则（启用 {} 条，耗时 {} ms）",
            remote_addr, info.version, info.total_rules, info.enabled_rules, reload_ms
        ),
        "POST /api/rules/reload",
        &remote_addr,
    );

    let mut val = serde_json::to_value(&info).map_err(|e| internal_err(e.into()))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("reload_ms".to_string(), json!(reload_ms));
    }
    Ok(Json(val))
}

// ============================================================================
// Thresholds & Multi-Channel Webhook Settings Endpoints
// ============================================================================

async fn get_thresholds(
    State(state): State<Arc<AppState>>,
) -> Result<Json<ThresholdConfig>, (StatusCode, Json<Value>)> {
    state
        .storage
        .get_thresholds()
        .map(Json)
        .map_err(internal_err)
}

async fn update_thresholds(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Json(updates): Json<Value>,
) -> Result<Json<ThresholdConfig>, (StatusCode, Json<Value>)> {
    let mut current = state.storage.get_thresholds().map_err(internal_err)?;
    if let Some(obj) = updates.as_object() {
        if let Some(v) = obj.get("cpu_warn").and_then(Value::as_f64) {
            current.cpu_warn = v;
        }
        if let Some(v) = obj.get("cpu_crit").and_then(Value::as_f64) {
            current.cpu_crit = v;
        }
        if let Some(v) = obj.get("mem_warn").and_then(Value::as_f64) {
            current.mem_warn = v;
        }
        if let Some(v) = obj.get("mem_crit").and_then(Value::as_f64) {
            current.mem_crit = v;
        }
        if let Some(v) = obj.get("disk_warn").and_then(Value::as_f64) {
            current.disk_warn = v;
        }
        if let Some(v) = obj.get("disk_crit").and_then(Value::as_f64) {
            current.disk_crit = v;
        }
        if let Some(v) = obj.get("ssh_fail_threshold").and_then(Value::as_u64) {
            current.ssh_fail_threshold = v.min(u32::MAX as u64) as u32;
        }
    }

    let saved = state
        .storage
        .save_thresholds(&current)
        .map_err(|e| bad_request(e.to_string()))?;
    state.engine.update_thresholds(&saved);

    let _ = state.storage.add_audit_log(
        state.local_node_id(),
        "config",
        "update_thresholds",
        "thresholds",
        "ok",
        &format!(
            "[来源 {}] 更新告警阈值策略：CPU({:.0}/{:.0}%) 内存({:.0}/{:.0}%) 磁盘({:.0}/{:.0}%) SSH失败({}次)",
            remote_addr,
            saved.cpu_warn,
            saved.cpu_crit,
            saved.mem_warn,
            saved.mem_crit,
            saved.disk_warn,
            saved.disk_crit,
            saved.ssh_fail_threshold
        ),
        "PUT /api/settings/thresholds",
        &remote_addr,
    );

    Ok(Json(saved))
}

async fn get_webhooks(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let webhooks = state.storage.get_webhooks().map_err(internal_err)?;
    Ok(Json(json!({ "webhooks": webhooks })))
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum UpdateWebhooksPayload {
    Wrapped { webhooks: Vec<WebhookTarget> },
    List(Vec<WebhookTarget>),
}

async fn update_webhooks(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Json(payload): Json<UpdateWebhooksPayload>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let list = match payload {
        UpdateWebhooksPayload::Wrapped { webhooks } => webhooks,
        UpdateWebhooksPayload::List(webhooks) => webhooks,
    };

    let saved = state
        .storage
        .save_webhooks(&list)
        .map_err(|e| bad_request(e.to_string()))?;

    let enabled_cnt = saved.iter().filter(|w| w.enabled).count();
    let _ = state.storage.add_audit_log(
        state.local_node_id(),
        "config",
        "update_webhooks",
        "webhooks",
        "ok",
        &format!(
            "[来源 {}] 更新 Webhook 告警通道配置：共 {} 个通道（启用 {} 个）",
            remote_addr,
            saved.len(),
            enabled_cnt
        ),
        "PUT /api/settings/webhooks",
        &remote_addr,
    );

    Ok(Json(json!({ "webhooks": saved })))
}

#[derive(Debug, Deserialize)]
struct TestWebhookPayload {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    webhook: Option<WebhookTarget>,
}

async fn test_webhook(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Json(payload): Json<TestWebhookPayload>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let target = if let Some(wh) = payload.webhook {
        wh
    } else if let Some(ref id) = payload.id {
        let all = state.storage.get_webhooks().map_err(internal_err)?;
        all.into_iter()
            .find(|w| w.id == *id)
            .ok_or_else(|| bad_request(format!("未找到 ID 为 {id} 的 Webhook 通道")))?
    } else {
        return Err(bad_request("请提供待测试的 webhook 对象或通道 id"));
    };

    let hostname = state
        .storage
        .get_node(state.local_node_id())
        .ok()
        .flatten()
        .map(|n| n.hostname)
        .unwrap_or_else(|| state.local_node_id().to_string());

    let res = state
        .webhooks
        .test_target(target.clone(), state.local_node_id().to_string(), hostname)
        .await;

    let _ = state.storage.add_audit_log(
        state.local_node_id(),
        "webhook",
        "test_webhook",
        &target.name,
        if res.ok { "ok" } else { "error" },
        &format!(
            "[来源 {}] 测试 Webhook 通道“{}” ({:?})：{}",
            remote_addr, target.name, target.channel, res.message
        ),
        "POST /api/settings/webhooks/test",
        &remote_addr,
    );

    Ok(Json(
        serde_json::to_value(res).map_err(|e| internal_err(e.into()))?,
    ))
}

// ============================================================================
// Audit Logs, Markdown Report Export & Native SSE Stream
// ============================================================================

#[derive(Debug, Deserialize)]
struct AuditQuery {
    node_id: Option<String>,
    category: Option<String>,
    limit: Option<usize>,
}

async fn list_audit_logs(
    State(state): State<Arc<AppState>>,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let logs = state
        .storage
        .list_audit_logs(q.node_id.as_deref(), q.category.as_deref(), limit)
        .map_err(internal_err)?;
    let count = logs.len();
    Ok(Json(json!({
        "logs": logs,
        "count": count,
    })))
}

#[derive(Debug, Deserialize)]
struct ReportQuery {
    node_id: Option<String>,
    download: Option<String>,
}

async fn export_report(
    State(state): State<Arc<AppState>>,
    Query(q): Query<ReportQuery>,
) -> Result<Response, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    let st = Arc::clone(&state);
    let nid = node_id.clone();

    let md = tokio::task::spawn_blocking(move || {
        let node = st.storage.get_node(&nid).ok().flatten();
        let metric = st.get_metrics(&nid, false);
        let scan = st.get_security_scan(&nid);
        let logs = st
            .storage
            .list_audit_logs(Some(&nid), None, 30)
            .unwrap_or_default();
        report::render_markdown_report(&nid, node.as_ref(), metric.as_ref(), scan.as_ref(), &logs)
    })
    .await
    .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    if q.download.as_deref() == Some("1") {
        let safe_node: String = node_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .collect();
        let stamp = Utc::now().format("%Y%m%d-%H%M%S");
        let filename = format!(
            "hostlens-report-{}-{}.md",
            if safe_node.is_empty() {
                "local"
            } else {
                &safe_node
            },
            stamp
        );
        let disp = format!("attachment; filename=\"{filename}\"");
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/markdown; charset=utf-8")
            .header(header::CONTENT_DISPOSITION, disp)
            .body(axum::body::Body::from(md))
            .map_err(|e| internal_err(e.into()))?;
        return Ok(resp);
    }

    Ok(Json(json!({
        "node_id": node_id,
        "markdown": md,
        "generated_at": now_iso(),
    }))
    .into_response())
}

async fn event_stream(
    State(state): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = state.event_tx.subscribe();
    let initial = RealtimeEvent::Connected {
        version: env!("CARGO_PKG_VERSION").to_string(),
        mode: NodeMode::Hub,
        node_id: state.local_node_id().to_string(),
        timestamp: now_unix(),
    };
    let heartbeat = tokio::time::interval(Duration::from_secs(20));

    let s = stream::unfold(
        (Some(initial), rx, heartbeat),
        |(mut init, mut rx, mut hb)| async move {
            if let Some(ev) = init.take() {
                let name = ev.event_name();
                let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                // Consume immediate tick so first heartbeat fires after 20s.
                hb.tick().await;
                return Some((Ok(Event::default().event(name).data(data)), (None, rx, hb)));
            }

            loop {
                tokio::select! {
                    msg = rx.recv() => {
                        match msg {
                            Ok(ev) => {
                                let name = ev.event_name();
                                let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                                return Some((Ok(Event::default().event(name).data(data)), (None, rx, hb)));
                            }
                            Err(RecvError::Lagged(_)) => continue,
                            Err(RecvError::Closed) => return None,
                        }
                    }
                    _ = hb.tick() => {
                        let ev = RealtimeEvent::Heartbeat { timestamp: now_unix() };
                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                        return Some((Ok(Event::default().event("heartbeat").data(data)), (None, rx, hb)));
                    }
                }
            }
        },
    );

    Sse::new(s)
}

// ============================================================================
// Sandbox Demo Drill Endpoints
// ============================================================================

#[derive(Debug, Default, Deserialize)]
struct StressPayload {
    duration: Option<u64>,
}

async fn demo_stress(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Query(q): Query<NodeQuery>,
    body: Option<Json<StressPayload>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    if !state.is_local_node(&node_id) {
        return Err(bad_request("安全测试控制台仅作用于本机沙箱环境"));
    }
    let duration = body.and_then(|b| b.0.duration).unwrap_or(8).clamp(3, 15);

    let st = Arc::clone(&state);
    let addr = remote_addr.clone();
    let res = tokio::task::spawn_blocking(move || {
        let res = st.engine.demo_stress(&st.config, duration);
        let _ = st.storage.add_audit_log(
            st.local_node_id(),
            "demo",
            "demo_stress",
            "cpu/memory",
            if res.ok { "ok" } else { "error" },
            &format!("[来源 {}] {}", addr, res.message),
            &format!("hostlens demo stress --duration {duration}"),
            &addr,
        );
        res
    })
    .await
    .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    Ok(Json(
        serde_json::to_value(res).map_err(|e| internal_err(e.into()))?,
    ))
}

async fn demo_simulate(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Query(q): Query<NodeQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    if !state.is_local_node(&node_id) {
        return Err(bad_request("安全模拟演练仅作用于本机沙箱环境"));
    }

    let st = Arc::clone(&state);
    let addr = remote_addr.clone();
    let (res, scan) = tokio::task::spawn_blocking(move || {
        let res = st.engine.demo_simulate(&st.config);
        let _ = st.storage.add_audit_log(
            st.local_node_id(),
            "demo",
            "demo_simulate_attack",
            "sandbox",
            if res.ok { "alert" } else { "error" },
            &format!("[来源 {}] {}", addr, res.message),
            "hostlens demo simulate",
            &addr,
        );
        let scan = st.run_local_security_scan("demo_simulate");
        (res, scan)
    })
    .await
    .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    Ok(Json(json!({
        "ok": res.ok,
        "result": res,
        "scan": scan,
    })))
}

async fn demo_cleanup(
    State(state): State<Arc<AppState>>,
    ClientIp(remote_addr): ClientIp,
    Query(q): Query<NodeQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let node_id = state.resolve_node_id(q.node_id.as_deref());
    if !state.is_local_node(&node_id) {
        return Err(bad_request("演练清理仅作用于本机沙箱环境"));
    }

    let st = Arc::clone(&state);
    let addr = remote_addr.clone();
    let (res, scan) = tokio::task::spawn_blocking(move || {
        let res = st.engine.demo_cleanup(&st.config);
        let _ = st.storage.add_audit_log(
            st.local_node_id(),
            "demo",
            "demo_cleanup_attack",
            "sandbox",
            if res.ok { "ok" } else { "error" },
            &format!("[来源 {}] {}", addr, res.message),
            "hostlens demo cleanup",
            &addr,
        );
        let scan = st.run_local_security_scan("demo_cleanup");
        (res, scan)
    })
    .await
    .map_err(|e| internal_err(anyhow::anyhow!(e)))?;

    Ok(Json(json!({
        "ok": res.ok,
        "result": res,
        "scan": scan,
    })))
}

fn bad_request(msg: impl Into<String>) -> (StatusCode, Json<Value>) {
    let m = msg.into();
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "ok": false, "error": m, "message": m })),
    )
}

fn internal_err(err: anyhow::Error) -> (StatusCode, Json<Value>) {
    let m = err.to_string();
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "ok": false, "error": m, "message": m })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use hostlens_core::{HostLensConfig, NodeStatus, NodeSummary, RuleEngine};
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use crate::engine_bridge::MockEngine;
    use crate::storage::StorageManager;

    fn test_app(api_token: Option<&str>) -> Router {
        let cfg = HostLensConfig {
            api_token: api_token.map(str::to_string),
            ..HostLensConfig::default()
        };
        let storage =
            Arc::new(StorageManager::open_in_memory(cfg.thresholds.clone(), &[]).unwrap());
        let rules = Arc::new(std::sync::RwLock::new(
            RuleEngine::from_builtin().expect("builtin rules"),
        ));
        let engine = MockEngine::new();
        let state = AppState::new(cfg, storage, rules, engine);
        state.collect_local_metrics();
        build_router(state)
    }

    async fn json_body(resp: Response) -> Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn health_security_headers_and_csrf_protection() {
        let app = test_app(None);

        // GET /api/health returns 200 + security headers
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
        assert_eq!(resp.headers().get("x-frame-options").unwrap(), "SAMEORIGIN");
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        let body = json_body(resp).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["engine"], "hostlens-rs/native");

        // POST without X-HostLens-Request: 1 -> 403 CSRF blocked
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/security/scan")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // POST with X-HostLens-Request: 1 -> 200 OK
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/security/scan")
                    .header("X-HostLens-Request", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = json_body(resp).await;
        assert_eq!(body["score"], 100);
    }

    #[tokio::test]
    async fn api_token_auth_and_agent_ingest_flow() {
        let app = test_app(Some("secret-token-2026"));

        // /api/health and /api/auth/status remain accessible without token
        let health_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_resp.status(), StatusCode::OK);

        let auth_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/auth/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_resp.status(), StatusCode::OK);
        let auth_json = json_body(auth_resp).await;
        assert_eq!(auth_json["auth_required"], true);
        assert_eq!(auth_json["authenticated"], false);

        // Protected endpoint without token -> 401
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Agent ingest with valid X-API-Token works WITHOUT X-HostLens-Request header
        let ingest_payload = AgentIngestPayload {
            node: NodeSummary {
                node_id: "edge-demo-01".into(),
                hostname: "edge-demo-01".into(),
                ip: "198.51.100.20".into(),
                os: "Linux".into(),
                kernel: "6.1".into(),
                arch: "x86_64".into(),
                agent_version: "2.0.0".into(),
                mode: NodeMode::Agent,
                status: NodeStatus::Online,
                last_seen: now_unix(),
                last_seen_at: now_iso(),
                score: 95,
                active_threats: 1,
                rss_kb: 7200,
                fim_watcher_active: true,
            },
            metrics: None,
            security: None,
            fim_events: Vec::new(),
        };
        let ingest_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/nodes/ingest")
                    .header("X-API-Token", "secret-token-2026")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&ingest_payload).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ingest_resp.status(), StatusCode::OK);

        // Bearer auth lists both local and ingested remote node
        let nodes_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/nodes")
                    .header(header::AUTHORIZATION, "Bearer secret-token-2026")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(nodes_resp.status(), StatusCode::OK);
        let nodes_json = json_body(nodes_resp).await;
        assert_eq!(nodes_json["count"], 2);
    }

    #[tokio::test]
    async fn remediation_blocks_path_traversal_and_invalid_ip() {
        let app = test_app(None);

        // Path traversal rejected with 400
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/security/remediate")
                    .header("X-HostLens-Request", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"type":"restore_file","target":"/etc/../etc/shadow"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Invalid IP rejected with 400
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/security/remediate")
                    .header("X-HostLens-Request", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"type":"block_ip","target":"not-an-ip"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Threshold validation rejects warn >= crit
        let resp = app
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/settings/thresholds")
                    .header("X-HostLens-Request", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"cpu_warn":95,"cpu_crit":80}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn rules_webhooks_and_markdown_report_endpoints_work() {
        let app = test_app(None);

        // GET /api/rules
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/rules")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let rules_json = json_body(resp).await;
        assert!(rules_json["total_rules"].as_u64().unwrap() >= 20);

        // PUT /api/settings/webhooks + GET
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/settings/webhooks")
                    .header("X-HostLens-Request", "1")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"webhooks":[{"id":"ops-1","name":"Feishu Ops","channel":"feishu","url":"https://open.feishu.cn/open-apis/bot/v2/hook/test","enabled":true,"min_severity":"high","cooldown_sec":300}]}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // GET /api/report/export?download=1 returns markdown attachment
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/report/export?download=1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("text/markdown"));

        // POST /api/rules/reload works and returns reload_ms
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/rules/reload")
                    .header("X-HostLens-Request", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let reload_json = json_body(resp).await;
        assert!(reload_json.get("reload_ms").is_some());

        // Unknown /api/* route returns JSON 404
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/does-not-exist")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Root `/` serves embedded frontend HTML when web/dist is present
        let resp = app
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        if crate::embed::has_embedded_frontend() {
            assert!(resp
                .headers()
                .get(header::CONTENT_TYPE)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("text/html"));
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let html = String::from_utf8_lossy(&bytes);
            assert!(html.to_lowercase().contains("<!doctype html>"));
        }
    }

    #[tokio::test]
    async fn sse_stream_emits_connected_and_live_fim_events() {
        let cfg = HostLensConfig::default();
        let storage =
            Arc::new(StorageManager::open_in_memory(cfg.thresholds.clone(), &[]).unwrap());
        let rules = Arc::new(std::sync::RwLock::new(
            RuleEngine::from_builtin().expect("builtin rules"),
        ));
        let state = AppState::new(cfg, storage, rules, MockEngine::new());
        let app = build_router(Arc::clone(&state));

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/events/stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream"));
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-cache"
        );

        // Broadcast a live FIM alert and verify both connected + fim_realtime_alert frames arrive
        state.handle_fim_event(
            hostlens_core::FimRealtimeEvent {
                node_id: "local".into(),
                path: "/var/lib/hostlens/sandbox/critical_app.conf".into(),
                event_kind: "MODIFY".into(),
                detected_at: now_iso(),
                timestamp: now_unix(),
                latency_ms: 2,
                expected_hash: Some("aaa".into()),
                actual_hash: Some("bbb".into()),
                severity: hostlens_core::Severity::Critical,
                message: "sandbox config modified".into(),
            },
            "local",
        );

        let mut body = resp.into_body();
        let first_frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let first_text = String::from_utf8_lossy(&first_frame);
        assert!(first_text.contains("event: connected"));

        let second_frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let second_text = String::from_utf8_lossy(&second_frame);
        assert!(second_text.contains("event: fim_realtime_alert"));
        assert!(second_text.contains("critical_app.conf"));
    }
}
