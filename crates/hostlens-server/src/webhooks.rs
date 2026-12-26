use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use hmac::{Hmac, Mac};
use hostlens_core::{
    models::{now_iso, now_unix},
    Severity, WebhookChannel, WebhookTarget,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use tracing::{info, warn};
use url::{Host, Url};

type HmacSha256 = Hmac<Sha256>;

/// Structured security alert sent through configured Webhook channels.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookAlert {
    pub dedup_key: String,
    pub node_id: String,
    pub hostname: String,
    pub title: String,
    pub severity: Severity,
    pub summary: String,
    pub details: Vec<(String, String)>,
    pub timestamp: String,
}

/// Result of sending a test or live webhook notification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    pub message: String,
}

/// Pure-Rust (`ureq` + `rustls`, zero OpenSSL) multi-channel Webhook alert dispatcher
/// with severity filtering, per-target cooldown storm suppression, and SSRF defense-in-depth.
pub struct WebhookDispatcher {
    cooldowns: Mutex<HashMap<(String, String), Instant>>,
    allow_private_webhooks: bool,
}

impl Default for WebhookDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl WebhookDispatcher {
    pub fn new() -> Self {
        Self::with_allow_private(false)
    }

    pub fn with_allow_private(allow_private_webhooks: bool) -> Self {
        Self {
            cooldowns: Mutex::new(HashMap::new()),
            allow_private_webhooks,
        }
    }

    /// Check if `target` should receive `alert` based on enabled flag, severity threshold,
    /// and cooldown suppression window. Records the send timestamp when allowed.
    pub fn should_dispatch(&self, target: &WebhookTarget, alert: &WebhookAlert) -> bool {
        if !target.enabled {
            return false;
        }
        if alert.severity < target.min_severity {
            return false;
        }
        if target.cooldown_sec == 0 {
            return true;
        }
        let key = (target.id.clone(), alert.dedup_key.clone());
        let mut map = self.cooldowns.lock().expect("cooldown lock poisoned");
        let now = Instant::now();
        if let Some(prev) = map.get(&key) {
            if now.duration_since(*prev) < Duration::from_secs(target.cooldown_sec) {
                return false;
            }
        }
        map.insert(key, now);
        true
    }

    /// Dispatch an alert to all matching enabled targets asynchronously (non-blocking for Tokio).
    pub fn dispatch_async(
        self: &std::sync::Arc<Self>,
        targets: Vec<WebhookTarget>,
        alert: WebhookAlert,
    ) {
        let eligible: Vec<WebhookTarget> = targets
            .into_iter()
            .filter(|t| self.should_dispatch(t, &alert))
            .collect();
        if eligible.is_empty() {
            return;
        }

        let allow_private = self.allow_private_webhooks;
        tokio::task::spawn_blocking(move || {
            for target in eligible {
                let res = send_webhook_blocking(&target, &alert, allow_private);
                if res.ok {
                    info!(
                        webhook_id = %target.id,
                        channel = ?target.channel,
                        latency_ms = res.latency_ms,
                        "dispatched webhook security alert"
                    );
                } else {
                    warn!(
                        webhook_id = %target.id,
                        channel = ?target.channel,
                        error = %res.message,
                        "webhook delivery failed"
                    );
                }
            }
        });
    }

    /// Send a synchronous test notification (bypasses cooldown and enabled flags) on a blocking thread.
    pub async fn test_target(
        &self,
        target: WebhookTarget,
        node_id: String,
        hostname: String,
    ) -> WebhookDeliveryResult {
        let alert = WebhookAlert {
            dedup_key: format!("test:{}", target.id),
            node_id,
            hostname,
            title: "HostLens v2 Webhook 连通性测试".to_string(),
            severity: Severity::Info,
            summary: "这是一条来自 HostLens v2 Rust 引擎的告警通道测试消息，表明您的 Webhook 配置可正常接收安全事件。".to_string(),
            details: vec![
                ("引擎版本".to_string(), format!("HostLens v{}", env!("CARGO_PKG_VERSION"))),
                ("通道名称".to_string(), target.name.clone()),
                ("测试时间".to_string(), now_iso()),
            ],
            timestamp: now_iso(),
        };

        let allow_private = self.allow_private_webhooks;
        tokio::task::spawn_blocking(move || send_webhook_blocking(&target, &alert, allow_private))
            .await
            .unwrap_or_else(|e| WebhookDeliveryResult {
                ok: false,
                status_code: None,
                latency_ms: 0,
                message: format!("内部调度错误: {e}"),
            })
    }
}

/// Return `true` if an IPv4 address belongs to a loopback, private, link-local / cloud metadata,
/// CGNAT, unspecified (`0.0.0.0/8`), multicast, or broadcast range blocked by default SSRF rules.
pub fn is_blocked_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64; // 100.64.0.0/10
    let is_this_net = octets[0] == 0; // 0.0.0.0/8
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || is_cgnat
        || is_this_net
}

/// Return `true` if an IPv6 address (including IPv4-mapped `::ffff:a.b.c.d`) belongs to a
/// loopback, unique-local (`fc00::/7`), link-local (`fe80::/10`), unspecified (`::`), or
/// multicast range blocked by default SSRF rules.
pub fn is_blocked_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
    let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_ula || is_link_local
}

/// Return `true` if `ip` must be rejected by SSRF protection when `allow_private_webhooks == false`.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

/// Static URL validation (without DNS resolution) suitable for config save-time checks.
/// Always enforces `http`/`https` scheme and rejects literal private/loopback/metadata IPs
/// and `localhost` when `allow_private == false`.
pub fn validate_webhook_url_static(raw_url: &str, allow_private: bool) -> Result<Url, String> {
    let trimmed = raw_url.trim();
    let parsed = Url::parse(trimmed).map_err(|e| format!("Webhook URL 格式无效: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => {
            return Err(format!(
                "Webhook URL 协议不被允许 ({scheme}://)，仅支持 http:// 或 https://"
            ));
        }
    }

    let host = parsed
        .host()
        .ok_or_else(|| "Webhook URL 缺少有效的主机名".to_string())?;
    let _port = parsed
        .port_or_known_default()
        .ok_or_else(|| "Webhook URL 缺少有效端口".to_string())?;

    if !allow_private {
        match host {
            Host::Ipv4(v4) => {
                if is_blocked_ipv4(v4) {
                    return Err(format!(
                        "SSRF 防护已拦截目标地址 ({v4})：禁止访问回环、内网、云元数据或保留网段"
                    ));
                }
            }
            Host::Ipv6(v6) => {
                if is_blocked_ipv6(v6) {
                    return Err(format!(
                        "SSRF 防护已拦截目标地址 ({v6})：禁止访问回环、内网、链路本地或保留网段"
                    ));
                }
            }
            Host::Domain(domain) => {
                let lower = domain.trim_end_matches('.').to_ascii_lowercase();
                if lower == "localhost" || lower.ends_with(".localhost") {
                    return Err(format!(
                        "SSRF 防护已拦截本地主机目标 ({domain})：请启用 allow_private_webhooks 或使用公网地址"
                    ));
                }
            }
        }
    }

    Ok(parsed)
}

/// Full pre-flight SSRF URL validation: checks scheme (`http`/`https` only), parses host,
/// resolves ALL target socket addresses via `std::net::ToSocketAddrs`, and rejects any
/// loopback, private, link-local/metadata, CGNAT, unspecified, or multicast IP unless
/// `allow_private == true`.
pub fn validate_webhook_url(raw_url: &str, allow_private: bool) -> Result<(), String> {
    let parsed = validate_webhook_url_static(raw_url, allow_private)?;
    if allow_private {
        return Ok(());
    }

    let host_str = parsed
        .host_str()
        .ok_or_else(|| "Webhook URL 缺少有效主机名".to_string())?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "Webhook URL 缺少有效端口".to_string())?;

    // Strip IPv6 brackets when passing host to ToSocketAddrs
    let host_clean = host_str.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<_> = (host_clean, port)
        .to_socket_addrs()
        .map_err(|e| format!("Webhook 目标主机 DNS 解析失败 ({host_str}): {e}"))?
        .collect();

    if addrs.is_empty() {
        return Err(format!("Webhook 目标主机未解析到任何 IP 地址 ({host_str})"));
    }

    for sock in addrs {
        if is_blocked_ip(sock.ip()) {
            return Err(format!(
                "SSRF 防护已拦截目标解析地址 ({} -> {})：禁止访问回环、私网、云元数据、CGNAT 或组播地址",
                host_str,
                sock.ip()
            ));
        }
    }

    Ok(())
}

/// Build the target URL, JSON payload, and optional extra headers for any of the 6 supported channels.
pub fn build_channel_request(
    target: &WebhookTarget,
    alert: &WebhookAlert,
) -> (String, Value, Vec<(String, String)>) {
    let sev_label = severity_cn(alert.severity);
    let mut url = target.url.trim().to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    let detail_lines: String = alert
        .details
        .iter()
        .map(|(k, v)| format!("- **{k}**：{v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let markdown_body = format!(
        "**[HostLens 安全告警 · {sev_label}]** {}\n\n- **节点**：`{}` ({})\n- **摘要**：{}\n{}\n- **时间**：{}",
        alert.title,
        alert.node_id,
        alert.hostname,
        alert.summary,
        if detail_lines.is_empty() {
            String::new()
        } else {
            format!("\n{detail_lines}")
        },
        alert.timestamp
    );

    let payload = match target.channel {
        WebhookChannel::Generic => {
            let body = json!({
                "source": "hostlens",
                "version": env!("CARGO_PKG_VERSION"),
                "node_id": alert.node_id,
                "hostname": alert.hostname,
                "severity": alert.severity.as_str(),
                "title": alert.title,
                "summary": alert.summary,
                "details": alert.details.iter().map(|(k, v)| (k.clone(), Value::String(v.clone()))).collect::<serde_json::Map<String, Value>>(),
                "timestamp": alert.timestamp,
            });
            if let Some(secret) = target
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if let Ok(raw) = serde_json::to_vec(&body) {
                    if let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) {
                        mac.update(&raw);
                        let sig = hex::encode(mac.finalize().into_bytes());
                        headers.push(("X-HostLens-Signature".to_string(), format!("sha256={sig}")));
                    }
                }
            }
            body
        }
        WebhookChannel::Feishu => {
            let header_color = match alert.severity {
                Severity::Critical => "red",
                Severity::High => "orange",
                Severity::Medium => "yellow",
                _ => "blue",
            };
            let mut body = json!({
                "msg_type": "interactive",
                "card": {
                    "header": {
                        "title": {
                            "tag": "plain_text",
                            "content": format!("[HostLens · {sev_label}] {}", alert.title),
                        },
                        "template": header_color,
                    },
                    "elements": [
                        {
                            "tag": "markdown",
                            "content": markdown_body,
                        }
                    ]
                }
            });
            if let Some(secret) = target
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ts = now_unix().to_string();
                let key_str = format!("{ts}\n{secret}");
                if let Ok(mut mac) = HmacSha256::new_from_slice(key_str.as_bytes()) {
                    mac.update(b"");
                    let sign = base64::engine::general_purpose::STANDARD
                        .encode(mac.finalize().into_bytes());
                    if let Some(obj) = body.as_object_mut() {
                        obj.insert("timestamp".to_string(), Value::String(ts));
                        obj.insert("sign".to_string(), Value::String(sign));
                    }
                }
            }
            body
        }
        WebhookChannel::Dingtalk => {
            if let Some(secret) = target
                .secret
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let ts_ms = chrono::Utc::now().timestamp_millis();
                let to_sign = format!("{ts_ms}\n{secret}");
                if let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) {
                    mac.update(to_sign.as_bytes());
                    let b64 = base64::engine::general_purpose::STANDARD
                        .encode(mac.finalize().into_bytes());
                    let encoded = percent_encode_query(&b64);
                    let sep = if url.contains('?') { '&' } else { '?' };
                    url = format!("{url}{sep}timestamp={ts_ms}&sign={encoded}");
                }
            }
            json!({
                "msgtype": "markdown",
                "markdown": {
                    "title": format!("[HostLens · {sev_label}] {}", alert.title),
                    "text": format!("### [HostLens · {sev_label}] {}\n\n{markdown_body}", alert.title),
                }
            })
        }
        WebhookChannel::Wecom => {
            json!({
                "msgtype": "markdown",
                "markdown": {
                    "content": markdown_body,
                }
            })
        }
        WebhookChannel::Discord => {
            let color: u32 = match alert.severity {
                Severity::Critical => 0xDC2626,
                Severity::High => 0xD97706,
                Severity::Medium => 0xEA580C,
                Severity::Low => 0x64748B,
                Severity::Info => 0x2563EB,
            };
            let mut fields = vec![
                json!({ "name": "节点", "value": format!("`{}` ({})", alert.node_id, alert.hostname), "inline": true }),
                json!({ "name": "级别", "value": sev_label, "inline": true }),
            ];
            for (k, v) in &alert.details {
                fields.push(json!({ "name": k, "value": v, "inline": false }));
            }
            json!({
                "username": "HostLens Security",
                "embeds": [{
                    "title": format!("[{sev_label}] {}", alert.title),
                    "description": alert.summary,
                    "color": color,
                    "fields": fields,
                    "timestamp": alert.timestamp,
                }]
            })
        }
        WebhookChannel::Telegram => {
            let plain_details: String = alert
                .details
                .iter()
                .map(|(k, v)| format!("• {}: {}", k, v))
                .collect::<Vec<_>>()
                .join("\n");
            let text = format!(
                "*[HostLens · {sev_label}] {}*\n节点: `{}` ({})\n摘要: {}\n{}\n时间: {}",
                alert.title,
                alert.node_id,
                alert.hostname,
                alert.summary,
                plain_details,
                alert.timestamp
            );
            json!({
                "chat_id": target.chat_id.clone().unwrap_or_default(),
                "text": text,
                "parse_mode": "Markdown",
            })
        }
    };

    (url, payload, headers)
}

fn send_webhook_blocking(
    target: &WebhookTarget,
    alert: &WebhookAlert,
    allow_private: bool,
) -> WebhookDeliveryResult {
    let url_trimmed = target.url.trim();
    if let Err(reason) = validate_webhook_url(url_trimmed, allow_private) {
        return WebhookDeliveryResult {
            ok: false,
            status_code: None,
            latency_ms: 0,
            message: reason,
        };
    }

    let (final_url, payload, extra_headers) = build_channel_request(target, alert);
    if final_url != url_trimmed {
        if let Err(reason) = validate_webhook_url(&final_url, allow_private) {
            return WebhookDeliveryResult {
                ok: false,
                status_code: None,
                latency_ms: 0,
                message: reason,
            };
        }
    }

    // Disable automatic HTTP redirects so a public endpoint cannot 302-redirect into internal IPs.
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout_connect(Duration::from_secs(5))
        .timeout(Duration::from_secs(8))
        .build();

    let mut req = agent
        .post(&final_url)
        .set("Content-Type", "application/json; charset=utf-8")
        .set(
            "User-Agent",
            concat!("HostLens/", env!("CARGO_PKG_VERSION")),
        );
    for (k, v) in extra_headers {
        req = req.set(&k, &v);
    }

    let t0 = Instant::now();
    match req.send_json(payload) {
        Ok(resp) => {
            let status = resp.status();
            let latency_ms = t0.elapsed().as_millis() as u64;
            WebhookDeliveryResult {
                ok: (200..300).contains(&status),
                status_code: Some(status),
                latency_ms,
                message: format!("推送成功 (HTTP {status})"),
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            let latency_ms = t0.elapsed().as_millis() as u64;
            let body = resp.into_string().unwrap_or_default();
            let snippet: String = body.chars().take(160).collect();
            WebhookDeliveryResult {
                ok: false,
                status_code: Some(code),
                latency_ms,
                message: if snippet.is_empty() {
                    format!("目标端返回 HTTP {code}")
                } else {
                    format!("目标端返回 HTTP {code}: {snippet}")
                },
            }
        }
        Err(ureq::Error::Transport(err)) => {
            let latency_ms = t0.elapsed().as_millis() as u64;
            WebhookDeliveryResult {
                ok: false,
                status_code: None,
                latency_ms,
                message: format!("网络请求失败: {err}"),
            }
        }
    }
}

fn severity_cn(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "严重",
        Severity::High => "高危",
        Severity::Medium => "中危",
        Severity::Low => "低危",
        Severity::Info => "信息",
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_alert(sev: Severity) -> WebhookAlert {
        WebhookAlert {
            dedup_key: "scan:reverse_shell".into(),
            node_id: "local".into(),
            hostname: "prod-node-01".into(),
            title: "检测到高危异常行为".into(),
            severity: sev,
            summary: "安全评分降至 70 分".into(),
            details: vec![("检测模块".into(), "reverse_shell".into())],
            timestamp: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn builds_valid_payloads_for_all_six_channels() {
        let alert = sample_alert(Severity::Critical);

        let channels = [
            (WebhookChannel::Generic, "source"),
            (WebhookChannel::Feishu, "card"),
            (WebhookChannel::Dingtalk, "markdown"),
            (WebhookChannel::Wecom, "markdown"),
            (WebhookChannel::Discord, "embeds"),
            (WebhookChannel::Telegram, "chat_id"),
        ];

        for (channel, expected_key) in channels {
            let target = WebhookTarget {
                id: format!("id-{channel:?}"),
                name: format!("test-{channel:?}"),
                channel,
                url: "https://hooks.example.com/notify".into(),
                enabled: true,
                min_severity: Severity::High,
                cooldown_sec: 60,
                secret: Some("test-secret".into()),
                chat_id: Some("-100123456".into()),
            };
            let (url, payload, headers) = build_channel_request(&target, &alert);
            assert!(
                payload.get(expected_key).is_some(),
                "channel {channel:?} missing key {expected_key}: {payload}"
            );
            if channel == WebhookChannel::Generic {
                assert!(headers.iter().any(|(k, _)| k == "X-HostLens-Signature"));
            }
            if channel == WebhookChannel::Feishu {
                assert!(payload.get("sign").is_some());
                assert!(payload.get("timestamp").is_some());
            }
            if channel == WebhookChannel::Dingtalk {
                assert!(url.contains("timestamp="));
                assert!(url.contains("sign="));
            }
            if channel == WebhookChannel::Telegram {
                assert_eq!(payload["chat_id"], "-100123456");
            }
        }
    }

    #[test]
    fn enforces_severity_filter_and_cooldown_storm_suppression() {
        let dispatcher = WebhookDispatcher::new();
        let target = WebhookTarget {
            id: "wh-ops".into(),
            name: "Ops".into(),
            channel: WebhookChannel::Generic,
            url: "https://hooks.example.com/a".into(),
            enabled: true,
            min_severity: Severity::High,
            cooldown_sec: 300,
            secret: None,
            chat_id: None,
        };

        // Low severity filtered out
        assert!(!dispatcher.should_dispatch(&target, &sample_alert(Severity::Low)));
        // High severity allowed once, then suppressed within cooldown window
        assert!(dispatcher.should_dispatch(&target, &sample_alert(Severity::High)));
        assert!(!dispatcher.should_dispatch(&target, &sample_alert(Severity::Critical)));

        // Disabled target never dispatches
        let disabled = WebhookTarget {
            enabled: false,
            ..target
        };
        assert!(!dispatcher.should_dispatch(&disabled, &sample_alert(Severity::Critical)));
    }

    #[test]
    fn ssrf_protection_blocks_metadata_loopback_private_cgnat_multicast_and_non_http() {
        let blocked_urls = [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/hook",
            "http://127.10.20.30/hook",
            "http://[::1]:8080/hook",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:127.0.0.1]/hook",
            "http://10.0.0.1/internal",
            "http://172.16.0.1/internal",
            "http://192.168.1.100/internal",
            "http://100.64.0.1/cgnat",
            "http://0.0.0.0/zero",
            "http://224.0.0.1/multicast",
            "http://[fc00::1]/ula",
            "http://[fe80::1]/link-local",
            "http://[::]/unspecified",
            "http://localhost:28090/api/health",
            "file:///etc/passwd",
            "ftp://93.184.216.34/file",
            "gopher://127.0.0.1:6379/_INFO",
        ];

        for url in blocked_urls {
            assert!(
                validate_webhook_url(url, false).is_err(),
                "SSRF guard should have blocked {url}"
            );
        }

        // Public literal IPv4 passes SSRF validation when allow_private == false
        assert!(validate_webhook_url("https://93.184.216.34/webhook", false).is_ok());

        // Non-http(s) scheme is ALWAYS blocked even when allow_private == true
        assert!(validate_webhook_url("file:///etc/passwd", true).is_err());

        // Private/loopback URL is permitted when operator explicitly sets allow_private == true
        assert!(validate_webhook_url("http://10.0.0.1:9000/hook", true).is_ok());
        assert!(validate_webhook_url("http://127.0.0.1:9000/hook", true).is_ok());

        // End-to-end send_webhook_blocking short-circuits SSRF targets before touching network
        let target = WebhookTarget {
            id: "ssrf-test".into(),
            name: "SSRF".into(),
            channel: WebhookChannel::Generic,
            url: "http://169.254.169.254/latest/meta-data/".into(),
            enabled: true,
            min_severity: Severity::Info,
            cooldown_sec: 0,
            secret: None,
            chat_id: None,
        };
        let res = send_webhook_blocking(&target, &sample_alert(Severity::High), false);
        assert!(!res.ok);
        assert!(res.status_code.is_none());
        assert!(res.message.contains("SSRF"));
    }
}
