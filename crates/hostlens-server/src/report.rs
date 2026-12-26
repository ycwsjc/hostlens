use chrono::Utc;
use hostlens_core::{AuditEntry, DetectorStatus, MetricSnapshot, NodeSummary, SecurityScanResult};

/// Render a standardized Markdown performance & security inspection report.
pub fn render_markdown_report(
    node_id: &str,
    node: Option<&NodeSummary>,
    metric: Option<&MetricSnapshot>,
    scan: Option<&SecurityScanResult>,
    logs: &[AuditEntry],
) -> String {
    let generated_at = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();

    let (hostname, ip, os, kernel, arch) = if let Some(m) = metric {
        (
            m.host.hostname.as_str(),
            m.host.ip.as_str(),
            m.host.os.as_str(),
            m.host.kernel.as_str(),
            m.host.arch.as_str(),
        )
    } else if let Some(n) = node {
        (
            n.hostname.as_str(),
            n.ip.as_str(),
            n.os.as_str(),
            n.kernel.as_str(),
            n.arch.as_str(),
        )
    } else {
        ("-", "-", "-", "-", "-")
    };

    let rss_kb = metric
        .map(|m| m.collector_rss_kb)
        .filter(|v| *v > 0)
        .or_else(|| node.map(|n| n.rss_kb).filter(|v| *v > 0))
        .unwrap_or(0);
    let score = scan
        .map(|s| s.score)
        .or_else(|| node.map(|n| n.score))
        .unwrap_or(100);
    let total_findings = scan
        .map(|s| s.total_findings)
        .or_else(|| node.map(|n| n.active_threats))
        .unwrap_or(0);

    let mut lines = vec![
        "# HostLens v2 主机性能与安全巡检报告".to_string(),
        String::new(),
        format!("- 生成时间：`{generated_at}`"),
        format!(
            "- 引擎版本：`HostLens v{} (Rust Native Engine)`",
            env!("CARGO_PKG_VERSION")
        ),
        format!("- 节点标识：`{node_id}` · 主机 `{hostname}` (`{ip}`)"),
        format!("- 系统环境：`{os}` / 内核 `{kernel}` / 架构 `{arch}`"),
        if rss_kb > 0 {
            format!(
                "- 自身常驻内存：`{:.2} MB` ({rss_kb} KB RSS)",
                rss_kb as f64 / 1024.0
            )
        } else {
            "- 自身常驻内存：`--`".to_string()
        },
        format!("- 安全健康评分：**{score} / 100**（活跃风险 {total_findings} 项）"),
        String::new(),
        "## 一、核心资源与网络运行状态".to_string(),
        String::new(),
    ];

    if let Some(m) = metric {
        lines.extend([
            "| 指标项 | 当前值 | 说明 |".to_string(),
            "| :--- | :--- | :--- |".to_string(),
            format!(
                "| CPU 使用率 | `{:.1}%` | {} 核心，1/5/15m 负载：{:.2} / {:.2} / {:.2} |",
                m.cpu.usage_pct, m.cpu.cores, m.cpu.load_1m, m.cpu.load_5m, m.cpu.load_15m
            ),
            format!(
                "| 内存占用 | `{:.1}%` | 已用 {} MB / 总计 {} MB（可用 {} MB） |",
                m.memory.used_pct, m.memory.used_mb, m.memory.total_mb, m.memory.avail_mb
            ),
            format!(
                "| 根分区占用 | `{:.1}%` | 已用 {:.2} GB / 总计 {:.2} GB |",
                m.disk.root_used_pct, m.disk.root_used_gb, m.disk.root_total_gb
            ),
            format!(
                "| 磁盘读写 I/O | `读 {:.1} / 写 {:.1} KB/s` | 原生解析 `/proc/diskstats` |",
                m.disk.read_kbs, m.disk.write_kbs
            ),
            format!(
                "| 网络实时吞吐 | `入 {:.1} / 出 {:.1} KB/s` | 原生解析 `/proc/net/dev` |",
                m.network.rx_kbs, m.network.tx_kbs
            ),
            format!(
                "| 进程与监听端口 | `{} 进程 / {} 监听端口` | 运行中 {}，僵尸 {}；采样耗时 {} ms |",
                m.processes.total,
                m.listening_ports.len(),
                m.processes.running,
                m.processes.zombie,
                m.duration_ms
            ),
            String::new(),
        ]);
    } else {
        lines.push("暂无该节点的最新性能采样数据。".to_string());
        lines.push(String::new());
    }

    lines.push("## 二、6 项主机入侵检测结果".to_string());
    lines.push(String::new());

    if let Some(s) = scan {
        lines.push(format!(
            "- 最近体检时间：`{}` · 触发方式：`{}` · 全量耗时：`{} ms`",
            s.scanned_at, s.trigger, s.duration_ms
        ));
        lines.push(String::new());

        for det in &s.detectors {
            let status_label = match det.status {
                DetectorStatus::Ok => "正常",
                DetectorStatus::Warning => "预警",
                DetectorStatus::Critical => "高危",
            };
            lines.push(format!(
                "### {}（{} · 耗时 {} ms）",
                det.title, status_label, det.duration_ms
            ));
            lines.push(format!("- 摘要：{}", det.summary));
            lines.push(format!("- 检测引擎：`{}`", det.engine));
            for f in &det.findings {
                let rule_suffix = f
                    .rule_id
                    .as_deref()
                    .map(|r| format!(" [`{r}`]"))
                    .unwrap_or_default();
                lines.push(format!(
                    "  - **[{}]**{rule_suffix} {} — {}",
                    f.severity.as_str().to_uppercase(),
                    f.title,
                    f.detail
                ));
            }
            lines.push(String::new());
        }
    } else {
        lines.push("暂无安全检测记录。".to_string());
        lines.push(String::new());
    }

    lines.push("## 三、近期安全告警与处置审计记录".to_string());
    lines.push(String::new());
    if logs.is_empty() {
        lines.push("暂无审计记录。".to_string());
    } else {
        lines.push("| 时间 | 节点 | 类别 | 状态 | 说明 |".to_string());
        lines.push("| :--- | :--- | :--- | :--- | :--- |".to_string());
        for lg in logs {
            lines.push(format!(
                "| `{}` | `{}` | `{}` | `{}` | {} |",
                lg.created_at,
                lg.node_id,
                lg.category,
                lg.status,
                lg.message.replace('|', "/")
            ));
        }
    }

    lines.push(String::new());
    lines.join("\n")
}
