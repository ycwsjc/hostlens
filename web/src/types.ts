export interface HealthInfo {
  status: string
  version: string
  engine: string
  mode: string
  node_id?: string
  rss_kb?: number
  rss_mb?: number
  uptime_sec?: number
  started_at?: string
  fim_watcher_active?: boolean
  inotify_active?: boolean
  inotify_watched_count?: number
  auth_required?: boolean
}

export interface AuthStatus {
  auth_required: boolean
  authenticated: boolean
}

export interface NodeSummary {
  node_id: string
  hostname: string
  ip: string
  os: string
  kernel: string
  arch: string
  agent_version: string
  mode: string
  last_seen: number
  last_seen_at?: string
  status: string
  score: number
  active_threats: number
  rss_kb?: number
  rss_mb?: number
  fim_watcher_active?: boolean
  inotify_active?: boolean
}

export interface HostInfo {
  hostname: string
  ip: string
  os: string
  kernel: string
  arch?: string
  uptime_sec: number
}

export interface PartitionInfo {
  device: string
  mount: string
  total_gb: number
  used_gb: number
  avail_gb: number
  used_pct: number
}

export interface ServiceStatus {
  name: string
  status: string
}

export interface HostedEndpoint {
  name: string
  url: string
  http_code: number
  latency_ms: number
  healthy: boolean
}

export interface ThresholdAlert {
  metric: string
  severity: 'warning' | 'critical'
  message: string
}

export interface TopProcessItem {
  pid: number
  user: string
  cpu_pct: number
  mem_pct: number
  rss_kb?: number
  comm: string
  command: string
}

export interface ListeningPortItem {
  proto: string
  local_addr: string
  port: number
  process: string
  pid: number
}

export interface MetricSnapshot {
  node_id?: string
  collected_at: string
  timestamp: number
  duration_ms: number
  engine?: string
  source?: string
  script?: string
  command?: string
  collector_rss_kb?: number
  self_rss_kb?: number
  fim_watcher_active?: boolean
  inotify_active?: boolean
  inotify_watched_count?: number
  host: HostInfo
  cpu: {
    usage_pct: number
    user_pct: number
    sys_pct: number
    iowait_pct: number
    cores: number
    model: string
    load_1m: number
    load_5m: number
    load_15m: number
  }
  memory: {
    total_mb: number
    used_mb: number
    avail_mb: number
    used_pct: number
    swap_total_mb: number
    swap_used_mb: number
    swap_pct: number
  }
  disk: {
    root_total_gb: number
    root_used_gb: number
    root_avail_gb: number
    root_used_pct: number
    read_kbs: number
    write_kbs: number
    partitions: PartitionInfo[]
  }
  network: {
    rx_kbs: number
    tx_kbs: number
  }
  processes: {
    total: number
    running: number
    sleeping: number
    stopped: number
    zombie: number
  }
  services: ServiceStatus[]
  hosted_endpoints: HostedEndpoint[]
  top_processes?: TopProcessItem[]
  top_mem_processes?: TopProcessItem[]
  listening_ports?: ListeningPortItem[]
  threshold_alerts?: ThresholdAlert[]
}

export interface MetricHistoryPoint {
  ts: number
  collected_at: string
  cpu_pct: number
  cpu_user: number
  cpu_sys: number
  load_1m: number
  load_5m: number
  load_15m: number
  mem_pct: number
  mem_used_mb: number
  mem_total_mb: number
  disk_pct: number
  disk_read_kbs: number
  disk_write_kbs: number
  net_rx_kbs: number
  net_tx_kbs: number
}

export interface MetricHistoryResponse {
  node_id?: string
  range: string
  start_ts: number
  end_ts: number
  points: MetricHistoryPoint[]
  first_ts: number | null
  last_ts: number | null
  total_stored: number
}

export interface ProcessNode {
  pid: number
  ppid: number
  user: string
  comm: string
  exe: string
  cmdline: string
}

export interface RemediationAction {
  type: string
  target: string
  label: string
}

export interface RecentLogin {
  time: string
  method: string
  user: string
  ip: string
}

export interface Finding {
  id: string
  rule_id?: string | null
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  title: string
  detail: string
  evidence: Record<string, unknown>
  process_tree?: ProcessNode[]
  remediation: string
  action?: RemediationAction | null
}

export interface DetectorResult {
  detector: string
  title: string
  status: 'ok' | 'warning' | 'critical'
  risk_score_deduct: number
  summary: string
  engine?: string
  source?: string
  script?: string
  command?: string
  duration_ms: number
  checked_at: string
  recent_logins?: RecentLogin[]
  findings: Finding[]
}

export interface SecurityScanResult {
  node_id?: string
  timestamp: number
  scanned_at: string
  trigger: string
  duration_ms: number
  score: number
  total_findings: number
  critical_count: number
  high_count: number
  detectors: DetectorResult[]
}

export interface FimRealtimeEvent {
  id: string
  node_id?: string
  path: string
  event_kind: string
  detect_ms: number
  detected_at: string
  expected_hash?: string
  actual_hash?: string
  severity?: 'critical' | 'high' | 'medium' | 'low'
  message?: string
}

export interface RulePattern {
  id: string
  name: string
  category: string
  severity: 'critical' | 'high' | 'medium' | 'low' | string
  pattern: string
  description: string
  enabled: boolean
  tags?: string[]
}

export interface RuleSetResponse {
  version: string
  name: string
  description: string
  updated_at?: string
  loaded_at?: string
  source_path?: string
  rules_path?: string
  total_rules: number
  enabled_rules: number
  reload_ms?: number
  rules: RulePattern[]
  high_risk_temp_dirs: string[]
  interactive_shells: string[]
  default_fim_paths: string[]
}

export type WebhookChannel =
  | 'feishu'
  | 'dingtalk'
  | 'wecom'
  | 'discord'
  | 'telegram'
  | 'generic'

export interface WebhookTarget {
  id: string
  name: string
  channel: WebhookChannel
  url: string
  enabled: boolean
  min_severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
  cooldown_sec: number
  secret?: string
  chat_id?: string
}

export interface WebhookTestResult {
  ok: boolean
  status_code?: number
  latency_ms?: number
  message: string
}

export interface AuditLog {
  id: number
  node_id?: string
  ts: number
  created_at: string
  category: string
  action_type: string
  target: string
  status: string
  message: string
  command: string
  remote_addr?: string
}

export interface ThresholdConfig {
  cpu_warn: number
  cpu_crit: number
  mem_warn: number
  mem_crit: number
  disk_warn: number
  disk_crit: number
  ssh_fail_threshold: number
}

export interface EngineInspectPayload {
  title: string
  engine: string
  source: string
  duration_ms: number
  timestamp: string
  version?: string
  rss_label?: string
  raw: unknown
}
