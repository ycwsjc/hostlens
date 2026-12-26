use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use hostlens_core::{
    models::{now_iso, now_unix},
    AgentIngestPayload, FimRealtimeEvent, HostLensConfig, NodeMode, NodeStatus, NodeSummary,
    RuleEngine,
};
use tracing::{info, warn};

use crate::engine_bridge::HostEngine;

/// Run lightweight remote Agent mode:
/// periodically collects native metrics + runs all 6 HIDS detections + listens to Linux `inotify`
/// FIM events, pushing JSON bundles to `<hub>/api/nodes/ingest` via pure-Rust `ureq` (`rustls`).
pub async fn run_agent_loop(
    mut config: HostLensConfig,
    hub_url: String,
    token: Option<String>,
    node_id: Option<String>,
    interval_sec: u64,
    engine: Arc<dyn HostEngine>,
) -> Result<()> {
    if let Some(id) = node_id.filter(|s| !s.trim().is_empty()) {
        config.node_id = id.trim().to_string();
    } else if config.node_id == "local" {
        let host = std::env::var("HOSTNAME")
            .or_else(|_| std::env::var("COMPUTERNAME"))
            .unwrap_or_else(|_| "agent-node".to_string());
        config.node_id = host;
    }

    let endpoint = format!("{}/api/nodes/ingest", hub_url.trim_end_matches('/'));
    let effective_token = token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| config.effective_api_token().map(str::to_string));

    let mut rules = RuleEngine::load_or_builtin(&config.rules_path)?;
    let fim_handle = if config.enable_inotify_fim {
        engine.start_fim_watcher(&config)
    } else {
        crate::engine_bridge::FimWatcherHandle {
            active: false,
            watched_count: 0,
            receiver: None,
        }
    };
    let fim_active = fim_handle.active;
    let mut fim_rx = fim_handle.receiver;

    info!(
        node_id = %config.node_id,
        hub = %endpoint,
        interval_sec,
        fim_active,
        "HostLens v2 remote Agent started"
    );

    let mut ticker = tokio::time::interval(Duration::from_secs(interval_sec.max(3)));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("received shutdown signal, stopping HostLens Agent");
                break;
            }
            Some(mut fim_ev) = async {
                match fim_rx.as_mut() {
                    Some(rx) => loop {
                        match rx.recv().await {
                            Ok(ev) => break Some(ev),
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break None,
                        }
                    },
                    None => std::future::pending::<Option<FimRealtimeEvent>>().await,
                }
            } => {
                fim_ev.node_id = config.node_id.clone();
                let payload = build_fim_only_payload(&config, fim_active, &engine, fim_ev);
                let ep = endpoint.clone();
                let tok = effective_token.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(err) = post_ingest(&ep, tok.as_deref(), &payload) {
                        warn!(error = %err, "failed to push real-time FIM event to Hub");
                    }
                }).await;
            }
            _ = ticker.tick() => {
                let _ = rules.reload_if_changed();
                let cfg = config.clone();
                let rules_snap = rules.clone();
                let eng = Arc::clone(&engine);
                let ep = endpoint.clone();
                let tok = effective_token.clone();

                let _ = tokio::task::spawn_blocking(move || {
                    let mut metric = eng.collect_metrics(&cfg, &cfg.thresholds, fim_active);
                    metric.node_id = cfg.node_id.clone();
                    let mut scan = eng.run_security_scan(&cfg, &rules_snap, &cfg.thresholds, "agent");
                    scan.node_id = cfg.node_id.clone();

                    let node = NodeSummary {
                        node_id: cfg.node_id.clone(),
                        hostname: metric.host.hostname.clone(),
                        ip: metric.host.ip.clone(),
                        os: metric.host.os.clone(),
                        kernel: metric.host.kernel.clone(),
                        arch: metric.host.arch.clone(),
                        agent_version: env!("CARGO_PKG_VERSION").to_string(),
                        mode: NodeMode::Agent,
                        status: NodeStatus::Online,
                        last_seen: now_unix(),
                        last_seen_at: now_iso(),
                        score: scan.score,
                        active_threats: scan.total_findings,
                        rss_kb: if metric.collector_rss_kb > 0 {
                            metric.collector_rss_kb
                        } else {
                            eng.self_rss_kb()
                        },
                        fim_watcher_active: fim_active,
                    };

                    let payload = AgentIngestPayload {
                        node,
                        metrics: Some(metric),
                        security: Some(scan),
                        fim_events: Vec::new(),
                    };

                    match post_ingest(&ep, tok.as_deref(), &payload) {
                        Ok(()) => info!(node_id = %cfg.node_id, hub = %ep, "agent telemetry pushed"),
                        Err(err) => warn!(node_id = %cfg.node_id, hub = %ep, error = %err, "agent push failed"),
                    }
                }).await;
            }
        }
    }

    Ok(())
}

fn build_fim_only_payload(
    cfg: &HostLensConfig,
    fim_active: bool,
    engine: &Arc<dyn HostEngine>,
    ev: FimRealtimeEvent,
) -> AgentIngestPayload {
    let host = engine.local_host_info();
    AgentIngestPayload {
        node: NodeSummary {
            node_id: cfg.node_id.clone(),
            hostname: host.hostname,
            ip: host.ip,
            os: host.os,
            kernel: host.kernel,
            arch: host.arch,
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            mode: NodeMode::Agent,
            status: NodeStatus::Online,
            last_seen: now_unix(),
            last_seen_at: now_iso(),
            score: 80,
            active_threats: 1,
            rss_kb: engine.self_rss_kb(),
            fim_watcher_active: fim_active,
        },
        metrics: None,
        security: None,
        fim_events: vec![ev],
    }
}

fn post_ingest(endpoint: &str, token: Option<&str>, payload: &AgentIngestPayload) -> Result<()> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build();

    let mut req = agent
        .post(endpoint)
        .set("Content-Type", "application/json; charset=utf-8")
        .set("X-HostLens-Request", "1")
        .set(
            "User-Agent",
            concat!("HostLens-Agent/", env!("CARGO_PKG_VERSION")),
        );

    if let Some(tok) = token {
        req = req
            .set("X-API-Token", tok)
            .set("Authorization", &format!("Bearer {tok}"));
    }

    let body = serde_json::to_value(payload)?;
    let resp = req.send_json(body)?;
    if !(200..300).contains(&resp.status()) {
        anyhow::bail!("Hub returned HTTP {}", resp.status());
    }
    Ok(())
}
