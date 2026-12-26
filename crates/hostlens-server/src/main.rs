mod agent;
mod api;
mod embed;
mod engine_bridge;
mod report;
mod state;
mod storage;
mod webhooks;

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use hostlens_core::{DetectorStatus, HostLensConfig, RuleEngine, SecurityScanResult};
use tracing::info;
use tracing_subscriber::EnvFilter;

use crate::engine_bridge::{HostEngine, NativeEngine};
use crate::state::AppState;
use crate::storage::StorageManager;

#[derive(Debug, Parser)]
#[command(
    name = "hostlens",
    version,
    about = "HostLens v2 — Single-binary Rust Linux Security Monitoring, HIDS & Multi-Node Hub/Agent"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start all-in-one Hub + local Agent server with embedded Web UI & SSE
    Serve {
        /// Path to YAML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Override HTTP listen address (e.g. 0.0.0.0:28090)
        #[arg(short, long)]
        bind: Option<String>,
        /// Override persistent data directory for SQLite WAL & baselines
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Explicitly enable sandbox attack simulation and stress drill HTTP endpoints (`/api/demo/*`)
        #[arg(long, default_value_t = false)]
        enable_demo: bool,
    },
    /// Run lightweight remote node Agent pushing metrics, HIDS & inotify FIM to a Hub
    Agent {
        /// Central Hub base URL (e.g. http://10.0.0.10:28090)
        #[arg(long)]
        hub: String,
        /// Optional API token matching Hub's api_token
        #[arg(long)]
        token: Option<String>,
        /// Unique identifier for this node
        #[arg(long)]
        node_id: Option<String>,
        /// Collection & reporting interval in seconds
        #[arg(long, default_value_t = 15)]
        interval: u64,
        /// Optional YAML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Execute an immediate one-shot 6-module security scan
    Scan {
        /// Output structured JSON instead of a colored terminal report
        #[arg(long)]
        json: bool,
        /// Optional YAML configuration file
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Built-in sandboxed security & stress test drills
    Demo {
        #[command(subcommand)]
        action: DemoCommands,
        /// Optional YAML configuration file
        #[arg(short, long, global = true)]
        config: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum DemoCommands {
    /// Trigger isolated 6-category attack simulation inside sandbox
    Simulate,
    /// Clean up sandbox simulation artifacts and restore baseline
    Cleanup,
    /// Run controlled CPU stress test
    Stress {
        /// Duration in seconds (clamped to 3..=15)
        #[arg(long, default_value_t = 8)]
        duration: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Keep `hostlens scan --json` stdout 100% pure JSON by sending logs to stderr.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .compact()
        .init();

    match cli.command {
        Commands::Serve {
            config,
            bind,
            data_dir,
            enable_demo,
        } => run_serve(config.as_deref(), bind, data_dir, enable_demo).await,
        Commands::Agent {
            hub,
            token,
            node_id,
            interval,
            config,
        } => {
            let mut cfg = load_config(config.as_deref())?;
            if let Some(id) = node_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                cfg.node_id = id.to_string();
            } else if cfg.node_id == "local" {
                let host = hostlens_engine::local_host_info().hostname;
                if !host.is_empty() {
                    cfg.node_id = host;
                }
            }
            let rules = Arc::new(RwLock::new(RuleEngine::load_or_builtin(&cfg.rules_path)?));
            let engine = NativeEngine::new(cfg.clone(), rules)?;
            agent::run_agent_loop(cfg, hub, token, node_id, interval, engine).await
        }
        Commands::Scan { json, config } => run_cli_scan(config.as_deref(), json),
        Commands::Demo { action, config } => run_cli_demo(config.as_deref(), action),
    }
}

fn load_config(explicit_path: Option<&Path>) -> Result<HostLensConfig> {
    if let Some(path) = explicit_path {
        return HostLensConfig::load_from_file(path)
            .with_context(|| format!("failed to load config file {}", path.display()));
    }
    let default_yaml = Path::new("config.yaml");
    if default_yaml.exists() {
        return HostLensConfig::load_from_file(default_yaml)
            .with_context(|| "failed to load ./config.yaml".to_string());
    }
    Ok(HostLensConfig::default())
}

async fn run_serve(
    config_path: Option<&Path>,
    bind_override: Option<String>,
    data_dir_override: Option<PathBuf>,
    enable_demo: bool,
) -> Result<()> {
    let mut config = load_config(config_path)?;
    if let Some(bind) = bind_override.filter(|s| !s.trim().is_empty()) {
        config.bind_addr = bind.trim().to_string();
    }
    if let Some(dir) = data_dir_override {
        config.data_dir = dir.to_string_lossy().into_owned();
    }
    if enable_demo {
        config.enable_demo_endpoints = true;
    }
    config.validate()?;

    let db_path = PathBuf::from(&config.data_dir).join("hostlens.db");
    let storage = Arc::new(StorageManager::open(
        &db_path,
        config.thresholds.clone(),
        &config.webhooks,
    )?);
    let rules_engine = RuleEngine::load_or_builtin(&config.rules_path)?;
    let rule_count = rules_engine.metadata().total_rules;
    let rules = Arc::new(RwLock::new(rules_engine));
    let engine = NativeEngine::new(config.clone(), Arc::clone(&rules))?;

    let state = AppState::new(config.clone(), storage, rules, engine);
    state.start_background_tasks();

    let router = api::build_router(Arc::clone(&state));
    let addr: SocketAddr = config
        .bind_addr
        .parse()
        .with_context(|| format!("invalid bind address '{}'", config.bind_addr))?;

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind TCP listener on {addr}"))?;

    info!(
        version = env!("CARGO_PKG_VERSION"),
        bind = %addr,
        node_id = %config.node_id,
        db = %db_path.display(),
        rules = rule_count,
        embedded_web = embed::has_embedded_frontend(),
        auth_enabled = config.effective_api_token().is_some(),
        demo_endpoints = config.enable_demo_endpoints,
        allow_private_webhooks = config.allow_private_webhooks,
        trust_proxy_headers = config.trust_proxy_headers,
        "HostLens v2 Hub listening"
    );

    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("Axum HTTP server error")?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received, draining HostLens server");
}

fn run_cli_scan(config_path: Option<&Path>, as_json: bool) -> Result<()> {
    let config = load_config(config_path)?;
    let rules_engine = RuleEngine::load_or_builtin(&config.rules_path)?;
    let rules = Arc::new(RwLock::new(rules_engine.clone()));
    let engine = NativeEngine::new(config.clone(), rules)?;
    let result = engine.run_security_scan(&config, &rules_engine, &config.thresholds, "cli");

    if as_json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        print_scan_table(&result);
    }
    Ok(())
}

fn run_cli_demo(config_path: Option<&Path>, action: DemoCommands) -> Result<()> {
    let config = load_config(config_path)?;
    let rules = Arc::new(RwLock::new(RuleEngine::load_or_builtin(
        &config.rules_path,
    )?));
    let engine = NativeEngine::new(config.clone(), rules)?;
    let res = match action {
        DemoCommands::Simulate => engine.demo_simulate_detached(&config),
        DemoCommands::Cleanup => engine.demo_cleanup(&config),
        DemoCommands::Stress { duration } => engine.demo_stress(&config, duration.clamp(3, 15)),
    };
    println!("{}", serde_json::to_string_pretty(&res)?);
    if !res.ok {
        std::process::exit(1);
    }
    Ok(())
}

fn print_scan_table(scan: &SecurityScanResult) {
    let green = "\x1b[32m";
    let yellow = "\x1b[33m";
    let red = "\x1b[31m";
    let cyan = "\x1b[36m";
    let bold = "\x1b[1m";
    let reset = "\x1b[0m";

    let score_color = if scan.score >= 90 {
        green
    } else if scan.score >= 70 {
        yellow
    } else {
        red
    };

    println!(
        "\n{bold}{cyan}HostLens v{} — 6-Module Host Intrusion Detection Scan{reset}",
        env!("CARGO_PKG_VERSION")
    );
    println!(
        "Node: {} | Score: {bold}{score_color}{}/100{reset} | Findings: {} (critical: {}, high: {}) | Total: {} ms\n",
        scan.node_id,
        scan.score,
        scan.total_findings,
        scan.critical_count,
        scan.high_count,
        scan.duration_ms
    );

    println!(
        "{bold}{:<24} {:<10} {:>8} {:>8}  SUMMARY{reset}",
        "DETECTOR", "STATUS", "FINDINGS", "TIME"
    );
    println!("{}", "-".repeat(88));

    for det in &scan.detectors {
        let (badge_color, badge_text) = match det.status {
            DetectorStatus::Ok => (green, "OK"),
            DetectorStatus::Warning => (yellow, "WARN"),
            DetectorStatus::Critical => (red, "CRIT"),
        };
        println!(
            "{:<24} {badge_color}{:<10}{reset} {:>8} {:>5} ms  {}",
            det.detector,
            badge_text,
            det.findings.len(),
            det.duration_ms,
            det.summary
        );
    }

    if scan.total_findings > 0 {
        println!("\n{bold}Detailed Findings:{reset}");
        for det in &scan.detectors {
            for f in &det.findings {
                let c = match f.severity {
                    hostlens_core::Severity::Critical => red,
                    hostlens_core::Severity::High => yellow,
                    _ => cyan,
                };
                println!(
                    "  {c}[{}]{reset} ({}) {} — {}",
                    f.severity.as_str().to_uppercase(),
                    det.detector,
                    f.title,
                    f.detail
                );
            }
        }
    }
    println!();
}
