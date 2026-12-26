import type {
  AuditLog,
  AuthStatus,
  FimRealtimeEvent,
  HealthInfo,
  HostedEndpoint,
  MetricHistoryResponse,
  MetricSnapshot,
  NodeSummary,
  RulePattern,
  RuleSetResponse,
  SecurityScanResult,
  ThresholdConfig,
  WebhookTarget,
  WebhookTestResult,
} from '../types'

const TOKEN_STORAGE_KEY = 'hostlens_api_token'

export class ApiError extends Error {
  status: number
  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export function getStoredApiToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || ''
  } catch {
    return ''
  }
}

export function setStoredApiToken(token: string): void {
  try {
    const trimmed = token.trim()
    if (trimmed) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, trimmed)
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY)
    }
  } catch {
    // ignore storage errors
  }
}

type AuthHandler = () => void
let onUnauthorizedCallback: AuthHandler | null = null

export function setUnauthorizedHandler(handler: AuthHandler | null): void {
  onUnauthorizedCallback = handler
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const token = getStoredApiToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'X-HostLens-Request': '1',
    ...(init?.headers as Record<string, string> | undefined),
  }
  if (token) {
    headers['X-API-Token'] = token
    headers['Authorization'] = `Bearer ${token}`
  }

  const res = await fetch(url, {
    ...init,
    headers,
  })

  if (res.status === 401) {
    onUnauthorizedCallback?.()
  }

  if (!res.ok) {
    const text = await res.text().catch(() => '')
    let message = text || `HTTP ${res.status}`
    try {
      const parsed = JSON.parse(text) as { error?: string; message?: string }
      if (parsed.error || parsed.message) {
        message = parsed.error || parsed.message || message
      }
    } catch {
      // keep raw text
    }
    throw new ApiError(message, res.status)
  }
  return res.json() as Promise<T>
}

function appendNodeId(qs: URLSearchParams, nodeId?: string): void {
  if (nodeId && nodeId.trim()) {
    qs.set('node_id', nodeId.trim())
  }
}

export function unwrapSsePayload<T = unknown>(raw: unknown): T {
  if (raw && typeof raw === 'object' && 'event' in raw && 'data' in raw) {
    return (raw as { data: T }).data
  }
  return raw as T
}

export function normalizeMetricSnapshot(raw: unknown): MetricSnapshot {
  const unwrapped = unwrapSsePayload<Record<string, unknown>>(raw)
  const obj = unwrapped ?? {}
  const endpoints = (obj.hosted_endpoints ?? obj.monitored_endpoints ?? obj.endpoints ?? []) as HostedEndpoint[]
  const rssKb =
    typeof obj.collector_rss_kb === 'number'
      ? obj.collector_rss_kb
      : typeof obj.self_rss_kb === 'number'
        ? obj.self_rss_kb
        : undefined
  const fimActive =
    typeof obj.fim_watcher_active === 'boolean'
      ? obj.fim_watcher_active
      : typeof obj.inotify_active === 'boolean'
        ? obj.inotify_active
        : undefined
  return {
    ...(obj as unknown as MetricSnapshot),
    collector_rss_kb: rssKb,
    self_rss_kb: rssKb,
    fim_watcher_active: fimActive,
    inotify_active: fimActive,
    hosted_endpoints: Array.isArray(endpoints) ? endpoints : [],
  }
}

export function normalizeFimEvent(raw: unknown): FimRealtimeEvent | null {
  const unwrapped = unwrapSsePayload<unknown>(raw)
  if (!unwrapped || typeof unwrapped !== 'object') return null
  const obj = unwrapped as Record<string, unknown>
  const path = String(obj.path ?? obj.file_path ?? '')
  if (!path) return null
  const detectMsRaw = obj.latency_ms ?? obj.detect_ms ?? obj.duration_ms ?? 0
  return {
    id: String(obj.id ?? `${obj.timestamp ?? Date.now()}-${path}`),
    node_id: obj.node_id ? String(obj.node_id) : undefined,
    path,
    event_kind: String(obj.event_kind ?? obj.event_type ?? obj.kind ?? 'MODIFY').toUpperCase(),
    detect_ms: Number(detectMsRaw) || 0,
    detected_at: String(obj.detected_at ?? obj.timestamp ?? new Date().toISOString()),
    expected_hash: obj.expected_hash
      ? String(obj.expected_hash)
      : obj.before_hash
        ? String(obj.before_hash)
        : undefined,
    actual_hash: obj.actual_hash
      ? String(obj.actual_hash)
      : obj.after_hash
        ? String(obj.after_hash)
        : undefined,
    severity: (obj.severity as FimRealtimeEvent['severity']) || 'critical',
    message: obj.message ? String(obj.message) : undefined,
  }
}

export function normalizeRuleSet(raw: unknown): RuleSetResponse {
  const obj = (raw ?? {}) as Record<string, unknown>
  const inner =
    obj.ruleset && typeof obj.ruleset === 'object'
      ? (obj.ruleset as Record<string, unknown>)
      : obj

  const asPatterns = (val: unknown): RulePattern[] =>
    Array.isArray(val) ? (val as RulePattern[]) : []
  const asStrings = (key: string): string[] => {
    const val = inner[key] ?? obj[key]
    return Array.isArray(val) ? val.map(String) : []
  }

  let flatRules: RulePattern[] = []
  if (Array.isArray(obj.rules)) {
    flatRules = obj.rules as RulePattern[]
  } else if (Array.isArray(inner.rules)) {
    flatRules = inner.rules as RulePattern[]
  } else {
    flatRules = [
      ...asPatterns(inner.ssh_failure_patterns),
      ...asPatterns(inner.reverse_shell_patterns),
      ...asPatterns(inner.cron_persistence_patterns),
      ...asPatterns(inner.suspicious_ssh_key_patterns),
      ...asPatterns(inner.malicious_process_patterns),
      ...asPatterns(inner.sudoers_danger_patterns),
    ]
  }

  const sourcePath = String(
    obj.source_path ?? obj.rules_path ?? inner.source_path ?? inner.rules_path ?? 'rules/builtin_rules.yaml'
  )
  const totalRules =
    typeof obj.total_rules === 'number' ? obj.total_rules : flatRules.length
  const enabledRules =
    typeof obj.enabled_rules === 'number'
      ? obj.enabled_rules
      : flatRules.filter((r) => r.enabled).length

  return {
    version: String(inner.version ?? obj.version ?? '2.0.0'),
    name: String(inner.name ?? obj.name ?? 'HostLens Built-in HIDS Ruleset'),
    description: String(inner.description ?? obj.description ?? ''),
    updated_at: inner.updated_at ? String(inner.updated_at) : undefined,
    loaded_at: obj.loaded_at ? String(obj.loaded_at) : undefined,
    source_path: sourcePath,
    rules_path: sourcePath,
    total_rules: totalRules,
    enabled_rules: enabledRules,
    reload_ms: typeof obj.reload_ms === 'number' ? obj.reload_ms : undefined,
    rules: flatRules,
    high_risk_temp_dirs: asStrings('high_risk_temp_dirs'),
    interactive_shells: asStrings('interactive_shells'),
    default_fim_paths: asStrings('default_fim_paths'),
  }
}

export function buildSseUrl(nodeId?: string, ticket?: string): string {
  const qs = new URLSearchParams()
  appendNodeId(qs, nodeId)
  if (ticket && ticket.trim()) {
    qs.set('ticket', ticket.trim())
  }
  const q = qs.toString()
  return q ? `/api/events/stream?${q}` : '/api/events/stream'
}

export const api = {
  async getHealth(): Promise<HealthInfo> {
    const raw = (await requestJson<Record<string, unknown>>('/api/health')) || {}
    const rssKb =
      typeof raw.rss_kb === 'number'
        ? raw.rss_kb
        : typeof raw.self_rss_kb === 'number'
          ? raw.self_rss_kb
          : typeof raw.memory_rss_kb === 'number'
            ? raw.memory_rss_kb
            : undefined
    const rssMb =
      typeof raw.rss_mb === 'number'
        ? raw.rss_mb
        : rssKb !== undefined
          ? Number((rssKb / 1024).toFixed(2))
          : undefined
    const fimActive =
      typeof raw.fim_watcher_active === 'boolean'
        ? raw.fim_watcher_active
        : typeof raw.inotify_active === 'boolean'
          ? raw.inotify_active
          : undefined
    return {
      ...(raw as unknown as HealthInfo),
      rss_kb: rssKb,
      rss_mb: rssMb,
      fim_watcher_active: fimActive,
      inotify_active: fimActive,
    }
  },

  async getAuthStatus(): Promise<AuthStatus> {
    try {
      return await requestJson<AuthStatus>('/api/auth/status')
    } catch {
      return { auth_required: false, authenticated: true }
    }
  },

  async issueSseTicket(): Promise<{ ticket: string; expires_in_sec: number }> {
    return requestJson<{ ticket: string; expires_in_sec: number }>('/api/auth/sse-ticket', {
      method: 'POST',
    })
  },

  async getNodes(): Promise<NodeSummary[]> {
    const res = await requestJson<NodeSummary[] | { nodes: NodeSummary[] }>('/api/nodes')
    if (Array.isArray(res)) return res
    return Array.isArray(res.nodes) ? res.nodes : []
  },

  async getLatestMetrics(nodeId?: string, refresh = false): Promise<MetricSnapshot> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    if (refresh) qs.set('refresh', '1')
    const q = qs.toString()
    const raw = await requestJson<unknown>(`/api/metrics/latest${q ? `?${q}` : ''}`)
    return normalizeMetricSnapshot(raw)
  },

  getMetricsHistory(params: {
    nodeId?: string
    range?: string
    start?: number
    end?: number
  }): Promise<MetricHistoryResponse> {
    const qs = new URLSearchParams()
    appendNodeId(qs, params.nodeId)
    if (params.range) qs.set('range', params.range)
    if (params.start !== undefined) qs.set('start', String(params.start))
    if (params.end !== undefined) qs.set('end', String(params.end))
    return requestJson(`/api/metrics/history?${qs.toString()}`)
  },

  getLatestSecurity(nodeId?: string): Promise<SecurityScanResult> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    const q = qs.toString()
    return requestJson(`/api/security/latest${q ? `?${q}` : ''}`)
  },

  triggerSecurityScan(nodeId?: string): Promise<SecurityScanResult> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    const q = qs.toString()
    return requestJson(`/api/security/scan${q ? `?${q}` : ''}`, { method: 'POST' })
  },

  async remediate(
    type: string,
    target: string,
    nodeId?: string
  ): Promise<{
    result: { ok: boolean; message: string; command: string }
    scan: SecurityScanResult
  }> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    const q = qs.toString()
    const raw = await requestJson<Record<string, unknown>>(
      `/api/security/remediate${q ? `?${q}` : ''}`,
      {
        method: 'POST',
        body: JSON.stringify({ type, target, ...(nodeId ? { node_id: nodeId } : {}) }),
      }
    )
    const result = (raw.result ?? {
      ok: Boolean(raw.ok),
      message: String(raw.message ?? ''),
      command: String(raw.command ?? ''),
    }) as { ok: boolean; message: string; command: string }
    return {
      result,
      scan: raw.scan as SecurityScanResult,
    }
  },

  async getRules(): Promise<RuleSetResponse> {
    const raw = await requestJson<unknown>('/api/rules')
    return normalizeRuleSet(raw)
  },

  async reloadRules(): Promise<RuleSetResponse> {
    const raw = await requestJson<unknown>('/api/rules/reload', { method: 'POST' })
    return normalizeRuleSet(raw)
  },

  async getWebhooks(): Promise<WebhookTarget[]> {
    const res = await requestJson<WebhookTarget[] | { webhooks: WebhookTarget[] }>(
      '/api/settings/webhooks'
    )
    if (Array.isArray(res)) return res
    return Array.isArray(res.webhooks) ? res.webhooks : []
  },

  async updateWebhooks(webhooks: WebhookTarget[]): Promise<WebhookTarget[]> {
    const res = await requestJson<WebhookTarget[] | { webhooks: WebhookTarget[] }>(
      '/api/settings/webhooks',
      {
        method: 'PUT',
        body: JSON.stringify({ webhooks }),
      }
    )
    if (Array.isArray(res)) return res
    return Array.isArray(res.webhooks) ? res.webhooks : webhooks
  },

  testWebhook(target: WebhookTarget): Promise<WebhookTestResult> {
    return requestJson('/api/settings/webhooks/test', {
      method: 'POST',
      body: JSON.stringify({ id: target.id, webhook: target }),
    })
  },

  async getAuditLogs(
    category = 'all',
    limit = 100,
    nodeId?: string
  ): Promise<{ logs: AuditLog[]; count: number }> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    qs.set('category', category)
    qs.set('limit', String(limit))
    const raw = await requestJson<AuditLog[] | { logs?: AuditLog[]; entries?: AuditLog[]; count?: number }>(
      `/api/audit/logs?${qs.toString()}`
    )
    if (Array.isArray(raw)) {
      return { logs: raw, count: raw.length }
    }
    const logs = Array.isArray(raw.logs)
      ? raw.logs
      : Array.isArray(raw.entries)
        ? raw.entries
        : []
    return { logs, count: typeof raw.count === 'number' ? raw.count : logs.length }
  },

  getThresholds(): Promise<ThresholdConfig> {
    return requestJson('/api/settings/thresholds')
  },

  updateThresholds(data: Partial<ThresholdConfig>): Promise<ThresholdConfig> {
    return requestJson('/api/settings/thresholds', {
      method: 'PUT',
      body: JSON.stringify(data),
    })
  },

  async getReportMarkdown(nodeId?: string): Promise<{ markdown: string; generated_at: string }> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    const q = qs.toString()
    const token = getStoredApiToken()
    const headers: Record<string, string> = {
      'X-HostLens-Request': '1',
    }
    if (token) {
      headers['X-API-Token'] = token
      headers['Authorization'] = `Bearer ${token}`
    }
    const res = await fetch(`/api/report/export${q ? `?${q}` : ''}`, { headers })
    if (res.status === 401) {
      onUnauthorizedCallback?.()
      throw new ApiError('需要有效的 API Token', 401)
    }
    if (!res.ok) {
      const errText = await res.text().catch(() => '')
      throw new ApiError(errText || `HTTP ${res.status}`, res.status)
    }
    const ct = res.headers.get('content-type') || ''
    if (ct.includes('application/json')) {
      return (await res.json()) as { markdown: string; generated_at: string }
    }
    const text = await res.text()
    return { markdown: text, generated_at: new Date().toISOString() }
  },

  async downloadReportMarkdown(nodeId?: string): Promise<void> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    qs.set('download', '1')
    const token = getStoredApiToken()
    const headers: Record<string, string> = {
      'X-HostLens-Request': '1',
    }
    if (token) {
      headers['X-API-Token'] = token
      headers['Authorization'] = `Bearer ${token}`
    }
    const res = await fetch(`/api/report/export?${qs.toString()}`, { headers })
    if (res.status === 401) {
      onUnauthorizedCallback?.()
      throw new ApiError('需要有效的 API Token 才能导出报告', 401)
    }
    if (!res.ok) {
      throw new ApiError(`导出报告失败 (HTTP ${res.status})`, res.status)
    }
    const blob = await res.blob()
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    const stamp = new Date().toISOString().slice(0, 10)
    a.download = `hostlens-report-${nodeId || 'local'}-${stamp}.md`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  },

  demoStress(duration = 8, nodeId?: string): Promise<{ ok: boolean; message: string; pid?: number }> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    const q = qs.toString()
    return requestJson(`/api/demo/stress${q ? `?${q}` : ''}`, {
      method: 'POST',
      body: JSON.stringify({ duration }),
    })
  },

  async demoSimulate(
    nodeId?: string
  ): Promise<{ result: { ok: boolean; message: string }; scan: SecurityScanResult }> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    const q = qs.toString()
    const raw = await requestJson<Record<string, unknown>>(
      `/api/demo/simulate${q ? `?${q}` : ''}`,
      { method: 'POST' }
    )
    const result = (raw.result ?? {
      ok: raw.ok !== false,
      message: String(raw.message ?? '安全模拟已完成'),
    }) as { ok: boolean; message: string }
    return { result, scan: raw.scan as SecurityScanResult }
  },

  async demoCleanup(
    nodeId?: string
  ): Promise<{ result: { ok: boolean; message: string }; scan: SecurityScanResult }> {
    const qs = new URLSearchParams()
    appendNodeId(qs, nodeId)
    const q = qs.toString()
    const raw = await requestJson<Record<string, unknown>>(
      `/api/demo/cleanup${q ? `?${q}` : ''}`,
      { method: 'POST' }
    )
    const result = (raw.result ?? {
      ok: raw.ok !== false,
      message: String(raw.message ?? '环境清理完成'),
    }) as { ok: boolean; message: string }
    return { result, scan: raw.scan as SecurityScanResult }
  },
}
