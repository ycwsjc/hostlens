import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Banner,
  Button,
  LayerProvider,
  StatusDot,
  useToast,
} from './astryx'
import { Theme } from '@astryxdesign/core/theme'
import { neutralTheme } from '@astryxdesign/theme-neutral/built'
import {
  BellRing,
  FileText,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  Moon,
  Network,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
} from 'lucide-react'
import {
  api,
  buildSseUrl,
  getStoredApiToken,
  normalizeFimEvent,
  normalizeMetricSnapshot,
  setStoredApiToken,
  setUnauthorizedHandler,
  unwrapSsePayload,
} from './api/client'
import { AuditView } from './components/AuditView'
import { NodeSwitcher } from './components/NodeSwitcher'
import {
  ApiTokenModal,
  DemoLabDrawer,
  EngineInspectorDrawer,
  ThresholdModal,
} from './components/Overlays'
import { PerformanceView } from './components/PerformanceView'
import { ProcessesView } from './components/ProcessesView'
import { RulesNotificationsView } from './components/RulesNotificationsView'
import { SecurityView } from './components/SecurityView'
import type {
  AuditLog,
  EngineInspectPayload,
  FimRealtimeEvent,
  HealthInfo,
  MetricHistoryPoint,
  MetricHistoryResponse,
  MetricSnapshot,
  NodeSummary,
  RuleSetResponse,
  SecurityScanResult,
  ThresholdConfig,
  WebhookTarget,
} from './types'

type TabId = 'overview' | 'processes' | 'security' | 'rules' | 'audit'

const RANGE_SECONDS: Record<string, number> = {
  '15m': 15 * 60,
  '1h': 60 * 60,
  '6h': 6 * 3600,
  '24h': 24 * 3600,
}

function snapshotToHistoryPoint(m: MetricSnapshot): MetricHistoryPoint {
  return {
    ts: m.timestamp,
    collected_at: m.collected_at,
    cpu_pct: m.cpu.usage_pct,
    cpu_user: m.cpu.user_pct,
    cpu_sys: m.cpu.sys_pct,
    load_1m: m.cpu.load_1m,
    load_5m: m.cpu.load_5m,
    load_15m: m.cpu.load_15m,
    mem_pct: m.memory.used_pct,
    mem_used_mb: m.memory.used_mb,
    mem_total_mb: m.memory.total_mb,
    disk_pct: m.disk.root_used_pct,
    disk_read_kbs: m.disk.read_kbs,
    disk_write_kbs: m.disk.write_kbs,
    net_rx_kbs: m.network.rx_kbs,
    net_tx_kbs: m.network.tx_kbs,
  }
}

function formatHealthRss(health: HealthInfo | null): string {
  if (!health) return 'Rust Engine'
  if (typeof health.rss_mb === 'number' && health.rss_mb > 0) {
    return `Rust Engine · ${health.rss_mb.toFixed(1)} MB RSS`
  }
  if (typeof health.rss_kb === 'number' && health.rss_kb > 0) {
    return `Rust Engine · ${(health.rss_kb / 1024).toFixed(1)} MB RSS`
  }
  return `Rust Engine · v${health.version || '2.0'}`
}

interface HostLensShellProps {
  themeMode: 'light' | 'dark'
  onToggleTheme: () => void
}

function HostLensShell({ themeMode, onToggleTheme }: HostLensShellProps) {
  const showToast = useToast()

  const [activeTab, setActiveTab] = useState<TabId>('overview')
  const [health, setHealth] = useState<HealthInfo | null>(null)
  const [nodes, setNodes] = useState<NodeSummary[]>([])
  const [selectedNodeId, setSelectedNodeId] = useState<string>('local')

  const [metric, setMetric] = useState<MetricSnapshot | null>(null)
  const [history, setHistory] = useState<MetricHistoryResponse | null>(null)
  const [rangeKey, setRangeKey] = useState<string>('1h')
  const [customRange, setCustomRange] = useState<{ start: number; end: number } | undefined>()

  const [scan, setScan] = useState<SecurityScanResult | null>(null)
  const [fimEvents, setFimEvents] = useState<FimRealtimeEvent[]>([])
  const [ruleset, setRuleset] = useState<RuleSetResponse | null>(null)
  const [webhooks, setWebhooks] = useState<WebhookTarget[]>([])

  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([])
  const [auditCategory, setAuditCategory] = useState<string>('all')
  const [thresholds, setThresholds] = useState<ThresholdConfig | null>(null)

  const [sseConnected, setSseConnected] = useState(false)
  const [liveAlertDismissed, setLiveAlertDismissed] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [remediatingKey, setRemediatingKey] = useState<string | null>(null)
  const [reloadingRules, setReloadingRules] = useState(false)
  const [savingWebhooks, setSavingWebhooks] = useState(false)
  const [testingWebhookId, setTestingWebhookId] = useState<string | null>(null)

  const [inspectPayload, setInspectPayload] = useState<EngineInspectPayload | null>(null)
  const [demoOpen, setDemoOpen] = useState(false)
  const [demoBusy, setDemoBusy] = useState<string | null>(null)
  const [demoMessage, setDemoMessage] = useState<string | null>(null)
  const [thresholdOpen, setThresholdOpen] = useState(false)

  const [apiToken, setApiToken] = useState<string>(() => getStoredApiToken())
  const [authRequired, setAuthRequired] = useState(false)
  const [authChecked, setAuthChecked] = useState(false)
  const [tokenModalOpen, setTokenModalOpen] = useState(false)
  const [authEpoch, setAuthEpoch] = useState(0)

  const rangeKeyRef = useRef(rangeKey)
  const auditCategoryRef = useRef(auditCategory)
  const selectedNodeRef = useRef(selectedNodeId)

  useEffect(() => {
    rangeKeyRef.current = rangeKey
  }, [rangeKey])
  useEffect(() => {
    auditCategoryRef.current = auditCategory
  }, [auditCategory])
  useEffect(() => {
    selectedNodeRef.current = selectedNodeId
  }, [selectedNodeId])

  const notify = useCallback(
    (message: string, type: 'info' | 'error' = 'info') => {
      showToast({
        body: message,
        type,
        isAutoHide: true,
        autoHideDuration: type === 'error' ? 5000 : 3200,
      })
    },
    [showToast]
  )

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setAuthRequired(true)
      setTokenModalOpen(true)
    })
    return () => setUnauthorizedHandler(null)
  }, [])

  const loadNodes = useCallback(async () => {
    try {
      const list = await api.getNodes()
      setNodes(list)
    } catch {
      // ignore transient node list error
    }
  }, [])

  const loadHistory = useCallback(
    async (nodeId: string, rk: string, custom?: { start: number; end: number }) => {
      try {
        const data = await api.getMetricsHistory(
          rk === 'custom' && custom
            ? { nodeId, range: 'custom', ...custom }
            : { nodeId, range: rk }
        )
        setHistory(data)
      } catch (err) {
        notify(`加载历史监控曲线失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
      }
    },
    [notify]
  )

  const loadAudit = useCallback(
    async (cat: string, nodeId: string) => {
      try {
        const res = await api.getAuditLogs(cat, 100, nodeId)
        setAuditLogs(res.logs)
      } catch (err) {
        notify(`加载审计日志失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
      }
    },
    [notify]
  )

  const loadNodeData = useCallback(
    async (nodeId: string) => {
      try {
        const [m, s] = await Promise.all([
          api.getLatestMetrics(nodeId),
          api.getLatestSecurity(nodeId),
        ])
        setMetric(m)
        setScan(s)
        await Promise.all([
          loadHistory(nodeId, rangeKeyRef.current),
          loadAudit(auditCategoryRef.current, nodeId),
        ])
      } catch (err) {
        notify(`加载节点 ${nodeId} 数据失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
      }
    },
    [loadHistory, loadAudit, notify]
  )

  // 初始化全局健康状态、鉴权状态、节点列表、阈值、规则集与 Webhook
  useEffect(() => {
    void (async () => {
      try {
        const [h, auth] = await Promise.all([api.getHealth(), api.getAuthStatus()])
        setHealth(h)
        const needAuth = Boolean(auth.auth_required || h.auth_required)
        setAuthRequired(needAuth)
        setAuthChecked(true)
        if (needAuth && !auth.authenticated && !getStoredApiToken()) {
          setTokenModalOpen(true)
          return
        }

        const [nodeList, th, rules, whs] = await Promise.all([
          api.getNodes().catch(() => [] as NodeSummary[]),
          api.getThresholds(),
          api.getRules().catch(() => null),
          api.getWebhooks().catch(() => [] as WebhookTarget[]),
        ])
        setNodes(nodeList)
        setThresholds(th)
        if (rules) setRuleset(rules)
        setWebhooks(whs)

        const initialNode =
          nodeList.find((n) => n.node_id === selectedNodeRef.current)?.node_id ||
          nodeList[0]?.node_id ||
          h.node_id ||
          'local'
        setSelectedNodeId(initialNode)
        await loadNodeData(initialNode)
      } catch (err) {
        notify(
          `初始化数据加载失败：${err instanceof Error ? err.message : '请检查后端服务'}`,
          'error'
        )
      }
    })()
  }, [authEpoch, loadNodeData, notify])

  // 单例原生 SSE 长连接（通过一次性短期 ticket 鉴权，严禁在 URL 中传输主 api_token）
  useEffect(() => {
    if (!authChecked) return
    const storedToken = getStoredApiToken()
    if (authRequired && !storedToken) {
      setSseConnected(false)
      return
    }

    let cancelled = false
    let es: EventSource | null = null
    let reconnectTimer: number | null = null

    const attachHandlers = (source: EventSource) => {
      source.addEventListener('connected', () => {
        setSseConnected(true)
      })

      source.addEventListener('heartbeat', () => {
        setSseConnected(true)
      })

      source.addEventListener('metrics_update', (ev) => {
        try {
          const latest = normalizeMetricSnapshot(JSON.parse((ev as MessageEvent).data))
          const eventNodeId = latest.node_id || 'local'
          if (eventNodeId !== selectedNodeRef.current) return

          setMetric(latest)

          const rssKb = latest.collector_rss_kb ?? latest.self_rss_kb
          if (typeof rssKb === 'number' && rssKb > 0) {
            setHealth((prev) =>
              prev
                ? {
                    ...prev,
                    rss_kb: rssKb,
                    rss_mb: Number((rssKb / 1024).toFixed(2)),
                  }
                : prev
            )
          }

          const rk = rangeKeyRef.current
          if (rk !== 'custom') {
            const span = RANGE_SECONDS[rk] ?? 3600
            const point = snapshotToHistoryPoint(latest)
            setHistory((prev) => {
              if (!prev) return prev
              const cutoff = latest.timestamp - span
              const existing = prev.points
              if (existing.length > 0 && existing[existing.length - 1].ts === point.ts) {
                return prev
              }
              const nextPoints = [...existing, point].filter((p) => p.ts >= cutoff)
              return {
                ...prev,
                end_ts: latest.timestamp,
                start_ts: cutoff,
                last_ts: latest.timestamp,
                first_ts: prev.first_ts ?? latest.timestamp,
                total_stored: prev.total_stored + 1,
                points: nextPoints,
              }
            })
          }
        } catch {
          // ignore malformed payload
        }
      })

      source.addEventListener('security_update', (ev) => {
        try {
          const unwrapped = unwrapSsePayload<
            | { changed?: boolean; trigger?: string; node_id?: string; scan?: SecurityScanResult }
            | SecurityScanResult
          >(JSON.parse((ev as MessageEvent).data))
          const nextScan =
            unwrapped && typeof unwrapped === 'object' && 'scan' in unwrapped && unwrapped.scan
              ? unwrapped.scan
              : (unwrapped as SecurityScanResult)
          const eventNodeId =
            (unwrapped && typeof unwrapped === 'object' && 'node_id' in unwrapped && unwrapped.node_id) ||
            nextScan.node_id ||
            'local'

          void loadNodes()
          if (eventNodeId !== selectedNodeRef.current) return

          setScan(nextScan)
          void loadAudit(auditCategoryRef.current, selectedNodeRef.current)
          if (nextScan.total_findings > 0) {
            setLiveAlertDismissed(false)
          }
        } catch {
          // ignore malformed payload
        }
      })

      source.addEventListener('fim_realtime_alert', (ev) => {
        try {
          const parsed = normalizeFimEvent(JSON.parse((ev as MessageEvent).data))
          if (!parsed) return
          if (parsed.node_id && parsed.node_id !== selectedNodeRef.current) return
          setFimEvents((prev) => [parsed, ...prev.filter((item) => item.id !== parsed.id)].slice(0, 12))
          setLiveAlertDismissed(false)
          notify(
            `inotify 实时告警：${parsed.path}（${parsed.event_kind}，耗时 ${parsed.detect_ms} ms）`,
            'error'
          )
          void loadAudit(auditCategoryRef.current, selectedNodeRef.current)
        } catch {
          // ignore malformed payload
        }
      })

      source.addEventListener('node_update', () => {
        void loadNodes()
      })

      source.onerror = () => {
        setSseConnected(false)
        source.close()
        if (!cancelled && reconnectTimer === null) {
          reconnectTimer = window.setTimeout(() => {
            reconnectTimer = null
            void connectSse()
          }, 3000)
        }
      }
    }

    const connectSse = async () => {
      if (cancelled) return
      let url = buildSseUrl()
      if (authRequired || getStoredApiToken()) {
        try {
          const { ticket } = await api.issueSseTicket()
          if (cancelled) return
          url = buildSseUrl(undefined, ticket)
        } catch {
          setSseConnected(false)
          if (!cancelled && reconnectTimer === null) {
            reconnectTimer = window.setTimeout(() => {
              reconnectTimer = null
              void connectSse()
            }, 4000)
          }
          return
        }
      }
      if (cancelled) return
      es?.close()
      es = new EventSource(url)
      attachHandlers(es)
    }

    void connectSse()

    return () => {
      cancelled = true
      if (reconnectTimer !== null) {
        window.clearTimeout(reconnectTimer)
      }
      es?.close()
    }
  }, [authChecked, authEpoch, authRequired, loadAudit, loadNodes, notify])

  // Ctrl+Shift+D 快捷唤出安全测试控制台
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === 'd') {
        e.preventDefault()
        setDemoOpen((v) => !v)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const handleSelectNode = (nodeId: string) => {
    if (nodeId === selectedNodeId) return
    setSelectedNodeId(nodeId)
    setFimEvents([])
    void loadNodeData(nodeId)
  }

  const handleRefreshMetrics = async () => {
    setRefreshing(true)
    try {
      const m = await api.getLatestMetrics(selectedNodeId, true)
      setMetric(m)
      await Promise.all([
        loadHistory(selectedNodeId, rangeKey, customRange),
        loadNodes(),
      ])
      notify(`已完成即时采样（耗时 ${m.duration_ms} ms）`, 'info')
    } catch (err) {
      notify(`立即采样失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setRefreshing(false)
    }
  }

  const handleRangeChange = (rk: string, custom?: { start: number; end: number }) => {
    setRangeKey(rk)
    setCustomRange(custom)
    void loadHistory(selectedNodeId, rk, custom)
  }

  const handleScan = async () => {
    setScanning(true)
    try {
      const res = await api.triggerSecurityScan(selectedNodeId)
      setScan(res)
      if (res.total_findings > 0) setLiveAlertDismissed(false)
      await Promise.all([loadAudit(auditCategory, selectedNodeId), loadNodes()])
      notify(
        res.total_findings === 0
          ? `全量检查通过：100 分（耗时 ${res.duration_ms} ms）`
          : `安全检查完成：检出 ${res.total_findings} 项风险（${res.score} 分，耗时 ${res.duration_ms} ms）`,
        res.total_findings === 0 ? 'info' : 'error'
      )
    } catch (err) {
      notify(`安全检查执行失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setScanning(false)
    }
  }

  const handleRemediate = async (type: string, target: string) => {
    const key = `${type}:${target}`
    setRemediatingKey(key)
    try {
      const res = await api.remediate(type, target, selectedNodeId)
      setScan(res.scan)
      await Promise.all([loadAudit(auditCategory, selectedNodeId), loadNodes()])
      if (!res.result.ok) {
        notify(`处置已拦截或未完成：${res.result.message}`, 'error')
      } else {
        notify(`处置成功：${res.result.message}`, 'info')
      }
    } catch (err) {
      notify(`执行安全处置失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setRemediatingKey(null)
    }
  }

  const handleReloadRules = async () => {
    setReloadingRules(true)
    try {
      const next = await api.reloadRules()
      setRuleset(next)
      await loadAudit(auditCategory, selectedNodeId)
      notify(`YAML 规则集已热重载（共 ${next.total_rules} 条规则）`, 'info')
    } catch (err) {
      notify(`规则热重载失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setReloadingRules(false)
    }
  }

  const handleSaveWebhooks = async (next: WebhookTarget[]) => {
    setSavingWebhooks(true)
    try {
      const saved = await api.updateWebhooks(next)
      setWebhooks(saved)
      await loadAudit(auditCategory, selectedNodeId)
      notify('Webhook 告警通道配置已保存', 'info')
    } catch (err) {
      notify(`保存 Webhook 配置失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
      throw err
    } finally {
      setSavingWebhooks(false)
    }
  }

  const handleTestWebhook = async (target: WebhookTarget) => {
    setTestingWebhookId(target.id)
    try {
      const res = await api.testWebhook(target)
      if (res.ok) {
        notify(
          `通道“${target.name}”测试推送成功${res.latency_ms ? `（${res.latency_ms} ms）` : ''}`,
          'info'
        )
      } else {
        notify(`通道“${target.name}”测试失败：${res.message}`, 'error')
      }
      await loadAudit(auditCategory, selectedNodeId)
    } catch (err) {
      notify(`测试发送失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setTestingWebhookId(null)
    }
  }

  const handleSaveThresholds = async (cfg: ThresholdConfig) => {
    try {
      const updated = await api.updateThresholds(cfg)
      setThresholds(updated)
      const fresh = await api.getLatestMetrics(selectedNodeId, true)
      setMetric(fresh)
      await loadAudit(auditCategory, selectedNodeId)
      notify('告警阈值策略已更新并立即生效', 'info')
    } catch (err) {
      notify(`保存阈值失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
      throw err
    }
  }

  const handleSaveToken = (token: string) => {
    setStoredApiToken(token)
    setApiToken(token)
    setAuthEpoch((v) => v + 1)
    notify(token ? 'API Token 已保存并重新建立连接' : '已清除本地 API Token 凭证', 'info')
  }

  const handleDemoStress = async () => {
    setDemoBusy('stress')
    try {
      const res = await api.demoStress(8, selectedNodeId)
      setDemoMessage(res.message)
      setActiveTab('overview')
      await loadAudit(auditCategory, selectedNodeId)
      notify(res.message, 'info')
    } catch (err) {
      notify(`启动性能压测失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setDemoBusy(null)
    }
  }

  const handleDemoSimulate = async () => {
    setDemoBusy('simulate')
    try {
      const res = await api.demoSimulate(selectedNodeId)
      setScan(res.scan)
      setLiveAlertDismissed(false)
      setDemoMessage(res.result.message)
      setActiveTab('security')
      await Promise.all([loadAudit(auditCategory, selectedNodeId), loadNodes()])
      notify(`安全模拟已完成，当前检测到 ${res.scan.total_findings} 项告警`, 'info')
    } catch (err) {
      notify(`触发安全模拟失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setDemoBusy(null)
    }
  }

  const handleDemoCleanup = async () => {
    setDemoBusy('cleanup')
    try {
      const res = await api.demoCleanup(selectedNodeId)
      setScan(res.scan)
      setFimEvents([])
      setDemoMessage(res.result.message)
      await Promise.all([loadAudit(auditCategory, selectedNodeId), loadNodes()])
      notify(`环境清理完成，当前安全评分 ${res.scan.score} 分`, 'info')
    } catch (err) {
      notify(`清理测试环境失败：${err instanceof Error ? err.message : '请求异常'}`, 'error')
    } finally {
      setDemoBusy(null)
    }
  }

  const openQuickInspector = () => {
    const rssKb = metric?.collector_rss_kb ?? metric?.self_rss_kb ?? health?.rss_kb
    const rssLabel = rssKb ? `${(rssKb / 1024).toFixed(1)} MB` : undefined

    if (activeTab === 'security' && scan && scan.detectors.length > 0) {
      const targetDet =
        scan.detectors.find((d) => d.findings.length > 0) || scan.detectors[0]
      setInspectPayload({
        title: targetDet.title,
        engine: targetDet.engine || health?.engine || 'Rust Native HIDS Engine',
        source: targetDet.source || targetDet.command || `hostlens_engine::detectors::${targetDet.detector}`,
        duration_ms: targetDet.duration_ms,
        timestamp: targetDet.checked_at,
        version: health?.version,
        rss_label: rssLabel,
        raw: targetDet,
      })
      return
    }
    if (metric) {
      setInspectPayload({
        title: `主机性能采集 (${selectedNodeId})`,
        engine: metric.engine || health?.engine || 'Rust Native /proc Collector',
        source: metric.source || '/proc/stat · /proc/meminfo · /proc/net/{tcp,udp} · /proc/diskstats',
        duration_ms: metric.duration_ms,
        timestamp: metric.collected_at,
        version: health?.version,
        rss_label: rssLabel,
        raw: { health, metric },
      })
      return
    }
    if (health) {
      setInspectPayload({
        title: 'HostLens Rust 引擎健康状态',
        engine: health.engine || 'Rust Native Engine',
        source: '/api/health',
        duration_ms: 0,
        timestamp: health.started_at || new Date().toISOString(),
        version: health.version,
        rss_label: rssLabel,
        raw: health,
      })
    }
  }

  const threatCount = scan?.total_findings ?? 0
  const showSecurityBanner = threatCount > 0 && !liveAlertDismissed

  const navItems: Array<{
    id: TabId
    label: string
    icon: typeof LayoutDashboard
    badge?: number
  }> = [
    { id: 'overview', label: '系统概览', icon: LayoutDashboard },
    { id: 'processes', label: '进程与网络', icon: Network },
    {
      id: 'security',
      label: '入侵检测',
      icon: ShieldAlert,
      badge: threatCount > 0 ? threatCount : undefined,
    },
    { id: 'rules', label: '规则与通知', icon: BellRing },
    { id: 'audit', label: '审计与报告', icon: FileText },
  ]

  return (
    <div className="flex min-h-screen flex-col lg:flex-row">
      {/* 左侧固定 240px 导航侧边栏 */}
      <aside className="w-full shrink-0 hl-sidebar lg:w-[240px]">
        <div className="flex flex-col justify-between lg:sticky lg:top-0 lg:h-screen lg:overflow-y-auto">
          <div>
            {/* 顶部品牌区 */}
            <div className="flex items-center gap-2.5 border-b px-4 py-3.5 hl-divider">
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-blue-600 text-white">
                <Shield className="h-[18px] w-[18px]" />
              </div>
              <div className="min-w-0 leading-tight">
                <div className="flex items-center gap-1.5">
                  <span className="text-base font-semibold tracking-tight hl-text-primary">
                    HostLens
                  </span>
                  <span className="rounded bg-blue-600/10 px-1.5 py-0.5 hl-mono text-xs font-semibold leading-none text-blue-700 dark:bg-blue-500/20 dark:text-blue-300">
                    v2
                  </span>
                </div>
                <div className="mt-0.5 truncate hl-mono text-xs tabular-nums hl-text-muted">
                  {formatHealthRss(health)}
                </div>
              </div>
            </div>

            {/* 多节点选择器 */}
            <NodeSwitcher
              nodes={nodes}
              selectedNodeId={selectedNodeId}
              onSelect={handleSelectNode}
              health={health}
              fallbackHost={metric?.host}
            />

            {/* 5 个主导航项 */}
            <nav className="space-y-1 p-3" aria-label="主导航">
              <div className="px-3 pb-1 pt-0.5 text-xs font-medium hl-text-muted">监控与防护</div>
              {navItems.map((item) => {
                const Icon = item.icon
                const active = activeTab === item.id
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveTab(item.id)}
                    aria-current={active ? 'page' : undefined}
                    className={`relative flex h-[40px] w-full items-center justify-between rounded-lg px-3 text-sm transition ${
                      active
                        ? 'bg-blue-600/10 font-semibold text-blue-700 dark:bg-blue-500/15 dark:text-blue-300'
                        : 'font-medium hl-text-secondary hl-row-hover'
                    }`}
                  >
                    {active && (
                      <span className="absolute left-0 top-2 bottom-2 w-[3px] rounded-r bg-blue-600 dark:bg-blue-400" />
                    )}
                    <span className="flex items-center gap-2.5">
                      <Icon className="h-[18px] w-[18px] shrink-0" />
                      <span>{item.label}</span>
                    </span>
                    {item.badge !== undefined && (
                      <span className="rounded-full bg-red-600 px-2 py-0.5 text-xs font-semibold leading-none text-white tabular-nums">
                        {item.badge}
                      </span>
                    )}
                  </button>
                )
              })}
            </nav>
          </div>

          {/* 侧边栏底部清晰功能入口 + 实时连接与引擎详情 */}
          <div>
            <div className="space-y-0.5 border-t p-3 hl-divider">
              <div className="px-3 pb-1 text-xs font-medium hl-text-muted">系统工具</div>

              <button
                type="button"
                onClick={() => setThresholdOpen(true)}
                className="flex h-[38px] w-full items-center gap-2.5 rounded-lg px-3 text-left text-sm font-medium hl-text-secondary hl-row-hover"
              >
                <SlidersHorizontal className="h-[18px] w-[18px] shrink-0" />
                <span>阈值策略配置</span>
              </button>

              <button
                type="button"
                onClick={() => setDemoOpen(true)}
                className="flex w-full items-center gap-2.5 rounded-lg px-3 py-1.5 text-left text-sm font-medium hl-text-secondary hl-row-hover"
              >
                <FlaskConical className="h-[18px] w-[18px] shrink-0" />
                <div className="min-w-0 flex-1 leading-tight">
                  <div>安全测试控制台</div>
                  <div className="mt-0.5 hl-mono text-xs hl-text-muted">Ctrl+Shift+D</div>
                </div>
              </button>

              <button
                type="button"
                onClick={() => setTokenModalOpen(true)}
                className="flex h-[38px] w-full items-center justify-between gap-2 rounded-lg px-3 text-left text-sm font-medium hl-text-secondary hl-row-hover"
              >
                <span className="flex items-center gap-2.5">
                  <KeyRound className="h-[18px] w-[18px] shrink-0" />
                  <span>API Token 凭证</span>
                </span>
                {(apiToken || authRequired) && (
                  <span
                    className={`rounded px-1.5 py-0.5 text-xs font-medium ${
                      apiToken
                        ? 'bg-emerald-600/12 text-emerald-700 dark:text-emerald-400'
                        : 'bg-amber-600/12 text-amber-800 dark:text-amber-300'
                    }`}
                  >
                    {apiToken ? '已设置' : '需鉴权'}
                  </span>
                )}
              </button>

              <button
                type="button"
                onClick={onToggleTheme}
                className="flex h-[38px] w-full items-center gap-2.5 rounded-lg px-3 text-left text-sm font-medium hl-text-secondary hl-row-hover"
              >
                {themeMode === 'light' ? (
                  <Moon className="h-[18px] w-[18px] shrink-0" />
                ) : (
                  <Sun className="h-[18px] w-[18px] shrink-0" />
                )}
                <span>{themeMode === 'light' ? '深色模式' : '浅色模式'}</span>
              </button>
            </div>

            {/* 最底部 SSE 状态与 Rust 引擎详情入口 */}
            <div className="space-y-1.5 border-t px-4 py-3 hl-divider">
              <div className="flex items-center gap-2 text-[13px] font-medium hl-text-secondary">
                <StatusDot
                  variant={sseConnected ? 'success' : 'warning'}
                  isPulsing={sseConnected}
                  label={sseConnected ? 'SSE 实时连接' : 'SSE 连接重连中'}
                />
                <span>{sseConnected ? 'SSE 实时连接' : 'SSE 重连中'}</span>
              </div>

              <button
                type="button"
                onClick={openQuickInspector}
                disabled={!metric && !scan && !health}
                className="flex w-full items-center justify-between rounded-md px-2 py-1.5 text-[13px] font-medium hl-text-muted hl-row-hover disabled:opacity-50"
              >
                <span>查看引擎详情</span>
                <span className="hl-mono text-xs">&gt;_</span>
              </button>
            </div>
          </div>
        </div>
      </aside>

      {/* 右侧主工作区 */}
      <main className="min-w-0 flex-1 px-6 py-5 lg:px-8">
        <div className="mx-auto max-w-[1220px] space-y-4">
          {showSecurityBanner && (
            <Banner
              status="error"
              container="card"
              isDismissable
              onDismiss={() => setLiveAlertDismissed(true)}
              dismissLabel="忽略提醒"
              title={`检测到 ${threatCount} 项活跃主机安全风险（当前安全评分 ${scan?.score ?? 0} 分）`}
              description={
                activeTab === 'security'
                  ? '请在下方单列安全工作台中逐项核查中文证据、进程链与哈希对比，并确认执行处置。'
                  : '建议立即切换至“入侵检测”页面查看完整证据链并处置风险。'
              }
              endContent={
                activeTab !== 'security' ? (
                  <Button
                    label="前往处置"
                    variant="destructive"
                    size="md"
                    onClick={() => setActiveTab('security')}
                  />
                ) : undefined
              }
            />
          )}

          {activeTab === 'overview' && (
            <PerformanceView
              metric={metric}
              history={history}
              thresholds={thresholds}
              health={health}
              selectedNodeId={selectedNodeId}
              rangeKey={rangeKey}
              isDark={themeMode === 'dark'}
              onRangeChange={handleRangeChange}
              onRefresh={() => void handleRefreshMetrics()}
              refreshing={refreshing}
              onInspect={setInspectPayload}
              onNotify={notify}
            />
          )}

          {activeTab === 'processes' && (
            <ProcessesView
              metric={metric}
              health={health}
              selectedNodeId={selectedNodeId}
              refreshing={refreshing}
              onRefresh={() => void handleRefreshMetrics()}
              onInspect={setInspectPayload}
            />
          )}

          {activeTab === 'security' && (
            <SecurityView
              scan={scan}
              health={health}
              fimEvents={fimEvents}
              onDismissFimEvents={() => setFimEvents([])}
              scanning={scanning}
              onScan={() => void handleScan()}
              onRemediate={handleRemediate}
              remediatingKey={remediatingKey}
              onInspect={setInspectPayload}
            />
          )}

          {activeTab === 'rules' && (
            <RulesNotificationsView
              ruleset={ruleset}
              webhooks={webhooks}
              reloadingRules={reloadingRules}
              savingWebhooks={savingWebhooks}
              testingWebhookId={testingWebhookId}
              onReloadRules={handleReloadRules}
              onSaveWebhooks={handleSaveWebhooks}
              onTestWebhook={handleTestWebhook}
            />
          )}

          {activeTab === 'audit' && (
            <AuditView
              logs={auditLogs}
              selectedNodeId={selectedNodeId}
              category={auditCategory}
              onCategoryChange={(cat) => {
                setAuditCategory(cat)
                void loadAudit(cat, selectedNodeId)
              }}
              onRefresh={() => void loadAudit(auditCategory, selectedNodeId)}
              onNotify={notify}
            />
          )}
        </div>
      </main>

      {/* 按需抽屉与弹窗 */}
      <EngineInspectorDrawer
        payload={inspectPayload}
        onClose={() => setInspectPayload(null)}
        onCopy={(msg) => notify(msg, 'info')}
      />
      <DemoLabDrawer
        open={demoOpen}
        onClose={() => setDemoOpen(false)}
        onStress={handleDemoStress}
        onSimulate={handleDemoSimulate}
        onCleanup={handleDemoCleanup}
        busyAction={demoBusy}
        lastMessage={demoMessage}
      />
      <ThresholdModal
        open={thresholdOpen}
        config={thresholds}
        onClose={() => setThresholdOpen(false)}
        onSave={handleSaveThresholds}
      />
      <ApiTokenModal
        open={tokenModalOpen}
        authRequired={authRequired}
        currentToken={apiToken}
        onClose={() => setTokenModalOpen(false)}
        onSave={handleSaveToken}
      />
    </div>
  )
}

export default function App() {
  const [themeMode, setThemeMode] = useState<'light' | 'dark'>(() => {
    try {
      const saved = localStorage.getItem('hostlens-color-scheme')
      if (saved === 'dark' || saved === 'light') return saved
    } catch {
      // ignore
    }
    return 'light'
  })

  useEffect(() => {
    const meta = document.querySelector('meta[name="color-scheme"]')
    if (meta) meta.setAttribute('content', themeMode)
    document.documentElement.setAttribute('data-theme', themeMode)
    try {
      localStorage.setItem('hostlens-color-scheme', themeMode)
    } catch {
      // ignore
    }
  }, [themeMode])

  return (
    <Theme theme={neutralTheme} mode={themeMode}>
      <LayerProvider toast={{ position: 'bottomEnd', maxVisible: 4 }}>
        <HostLensShell
          themeMode={themeMode}
          onToggleTheme={() => setThemeMode((m) => (m === 'light' ? 'dark' : 'light'))}
        />
      </LayerProvider>
    </Theme>
  )
}
