import { useMemo, useState } from 'react'
import {
  Banner,
  Button,
  EmptyState,
  SegmentedControl,
  SegmentedControlItem,
  Skeleton,
  StatusDot,
} from '../astryx'
import {
  Activity,
  Globe,
  Radar,
  RefreshCw,
  Server,
  Terminal,
} from 'lucide-react'
import { EChartBox, type HostLensChartOption } from './EChartBox'
import type {
  EngineInspectPayload,
  HealthInfo,
  MetricHistoryResponse,
  MetricSnapshot,
  ThresholdConfig,
} from '../types'

interface PerformanceViewProps {
  metric: MetricSnapshot | null
  history: MetricHistoryResponse | null
  thresholds: ThresholdConfig | null
  health: HealthInfo | null
  selectedNodeId: string
  rangeKey: string
  isDark: boolean
  onRangeChange: (range: string, custom?: { start: number; end: number }) => void
  onRefresh: () => void
  refreshing: boolean
  onInspect: (payload: EngineInspectPayload) => void
  onNotify: (message: string, type?: 'info' | 'error') => void
}

function formatUptime(sec: number): string {
  const days = Math.floor(sec / 86400)
  const hrs = Math.floor((sec % 86400) / 3600)
  const mins = Math.floor((sec % 3600) / 60)
  if (days > 0) return `${days}天 ${hrs}小时 ${mins}分`
  if (hrs > 0) return `${hrs}小时 ${mins}分`
  return `${mins}分钟`
}

function formatTimeLabel(ts: number): string {
  const d = new Date(ts * 1000)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

function toDatetimeLocalValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}`
}

export function PerformanceView({
  metric,
  history,
  thresholds,
  health,
  selectedNodeId,
  rangeKey,
  isDark,
  onRangeChange,
  onRefresh,
  refreshing,
  onInspect,
  onNotify,
}: PerformanceViewProps) {
  const [showCustom, setShowCustom] = useState(false)
  const [customStart, setCustomStart] = useState('')
  const [customEnd, setCustomEnd] = useState('')

  const axisColor = isDark ? '#8b949e' : '#64748b'
  const gridLineColor = isDark ? 'rgba(139,148,158,0.14)' : 'rgba(15,23,42,0.07)'
  const tooltipBg = isDark ? '#161b22' : '#ffffff'
  const tooltipBorder = isDark ? '#2a323f' : '#e2e8f0'
  const tooltipText = isDark ? '#f0f6fc' : '#0f172a'

  const points = history?.points ?? []
  const labels = useMemo(() => points.map((p) => formatTimeLabel(p.ts)), [points])

  const buildAreaOption = (
    unit: string,
    series: Array<{ name: string; color: string; data: number[] }>,
    maxY?: number
  ): HostLensChartOption => ({
    tooltip: {
      trigger: 'axis',
      backgroundColor: tooltipBg,
      borderColor: tooltipBorder,
      borderWidth: 1,
      textStyle: { color: tooltipText, fontSize: 13 },
    },
    legend: {
      top: 0,
      right: 0,
      textStyle: { color: axisColor, fontSize: 12 },
      itemWidth: 10,
      itemHeight: 6,
      itemGap: 14,
    },
    grid: { left: 8, right: 24, top: 30, bottom: 8, containLabel: true },
    xAxis: {
      type: 'category',
      boundaryGap: false,
      data: labels,
      axisLine: { lineStyle: { color: gridLineColor } },
      axisTick: { show: false },
      axisLabel: { color: axisColor, fontSize: 12 },
    },
    yAxis: {
      type: 'value',
      max: maxY,
      splitNumber: 4,
      splitLine: { lineStyle: { color: gridLineColor, type: 'dashed' } },
      axisLabel: { color: axisColor, fontSize: 12, formatter: `{value}${unit}` },
    },
    series: series.map((s) => ({
      name: s.name,
      type: 'line',
      smooth: 0.25,
      showSymbol: points.length <= 2,
      symbolSize: 5,
      lineStyle: { width: 2, color: s.color },
      itemStyle: { color: s.color },
      areaStyle: {
        color: {
          type: 'linear',
          x: 0,
          y: 0,
          x2: 0,
          y2: 1,
          colorStops: [
            { offset: 0, color: `${s.color}28` },
            { offset: 1, color: `${s.color}02` },
          ],
        },
      },
      data: s.data,
    })),
  })

  const cpuChart = useMemo(
    () =>
      buildAreaOption(
        '%',
        [
          { name: '总利用率', color: '#2563eb', data: points.map((p) => Number(p.cpu_pct.toFixed(1))) },
          { name: '用户态', color: '#0284c7', data: points.map((p) => Number(p.cpu_user.toFixed(1))) },
          { name: '内核态', color: '#d97706', data: points.map((p) => Number(p.cpu_sys.toFixed(1))) },
        ],
        100
      ),
    [points, isDark]
  )

  const memChart = useMemo(
    () =>
      buildAreaOption(
        'MB',
        [
          {
            name: '已用内存',
            color: '#059669',
            data: points.map((p) => Number(p.mem_used_mb.toFixed(0))),
          },
        ],
        metric ? Math.ceil(metric.memory.total_mb) : undefined
      ),
    [points, metric, isDark]
  )

  const netChart = useMemo(
    () =>
      buildAreaOption('KB/s', [
        { name: '入站带宽', color: '#0891b2', data: points.map((p) => Number(p.net_rx_kbs.toFixed(2))) },
        { name: '出站带宽', color: '#6366f1', data: points.map((p) => Number(p.net_tx_kbs.toFixed(2))) },
      ]),
    [points, isDark]
  )

  const diskIoChart = useMemo(
    () =>
      buildAreaOption('KB/s', [
        { name: '磁盘读取', color: '#10b981', data: points.map((p) => Number(p.disk_read_kbs.toFixed(2))) },
        { name: '磁盘写入', color: '#ea580c', data: points.map((p) => Number(p.disk_write_kbs.toFixed(2))) },
      ]),
    [points, isDark]
  )

  const openMetricsInspector = () => {
    if (!metric) return
    const rssKb = metric.collector_rss_kb ?? metric.self_rss_kb ?? health?.rss_kb
    onInspect({
      title: `主机性能指标采集 (${selectedNodeId})`,
      engine: metric.engine || health?.engine || 'Rust Native /proc Collector',
      source:
        metric.source ||
        metric.command ||
        '/proc/stat · /proc/meminfo · /proc/net/dev · /proc/diskstats · /proc/mounts',
      duration_ms: metric.duration_ms,
      timestamp: metric.collected_at,
      version: health?.version,
      rss_label: rssKb ? `${(rssKb / 1024).toFixed(1)} MB` : undefined,
      raw: metric,
    })
  }

  const handleSegmentChange = (val: string) => {
    if (val === 'custom') {
      if (!customStart || !customEnd) {
        const now = new Date()
        const thirtyMinAgo = new Date(now.getTime() - 30 * 60 * 1000)
        setCustomStart(toDatetimeLocalValue(thirtyMinAgo))
        setCustomEnd(toDatetimeLocalValue(now))
      }
      setShowCustom(true)
      return
    }
    setShowCustom(false)
    onRangeChange(val)
  }

  const applyCustomRange = () => {
    if (!customStart || !customEnd) {
      onNotify('请选择完整的开始与结束时间', 'error')
      return
    }
    const s = Math.floor(new Date(customStart).getTime() / 1000)
    const e = Math.floor(new Date(customEnd).getTime() / 1000)
    if (Number.isNaN(s) || Number.isNaN(e)) {
      onNotify('时间格式无效，请重新选择', 'error')
      return
    }
    if (s >= e) {
      onNotify('开始时间必须早于结束时间', 'error')
      return
    }
    onRangeChange('custom', { start: s, end: e })
  }

  const spanDesc = useMemo(() => {
    if (!history?.first_ts || !history?.last_ts) return '刚启动采集'
    const diff = Math.max(0, history.last_ts - history.first_ts)
    if (diff < 60) return `已采集 ${diff} 秒 · ${history.total_stored} 点`
    if (diff < 3600) return `已连续采集 ${Math.floor(diff / 60)} 分钟 · ${history.total_stored} 点`
    return `已连续采集 ${(diff / 3600).toFixed(1)} 小时 · ${history.total_stored} 点`
  }, [history])

  const cpuWarn = thresholds?.cpu_warn ?? 75
  const cpuCrit = thresholds?.cpu_crit ?? 90
  const memWarn = thresholds?.mem_warn ?? 85
  const memCrit = thresholds?.mem_crit ?? 95
  const diskWarn = thresholds?.disk_warn ?? 80
  const diskCrit = thresholds?.disk_crit ?? 90

  const thresholdAlerts = metric?.threshold_alerts ?? []
  const hasCritAlert = thresholdAlerts.some((a) => a.severity === 'critical')
  const activeSegment = showCustom ? 'custom' : rangeKey
  const endpoints = metric?.hosted_endpoints ?? []
  const inotifyActive =
    metric?.fim_watcher_active ??
    metric?.inotify_active ??
    health?.fim_watcher_active ??
    health?.inotify_active ??
    true
  const inotifyCount = metric?.inotify_watched_count ?? health?.inotify_watched_count

  const kpiCards = metric
    ? (() => {
        const cpuPct = metric.cpu.usage_pct
        const memPct = metric.memory.used_pct
        const diskPct = metric.disk.root_used_pct
        const loadRatio = Math.min(100, (metric.cpu.load_1m / Math.max(1, metric.cpu.cores)) * 100)

        const barColor = (val: number, warn: number, crit: number, base: string) =>
          val >= crit ? '#dc2626' : val >= warn ? '#d97706' : base

        const statusVariant = (
          val: number,
          warn: number,
          crit: number
        ): 'error' | 'warning' | 'success' =>
          val >= crit ? 'error' : val >= warn ? 'warning' : 'success'

        return [
          {
            label: 'CPU 使用率',
            value: `${cpuPct.toFixed(1)}%`,
            pct: Math.min(100, Math.max(0, cpuPct)),
            bar: barColor(cpuPct, cpuWarn, cpuCrit, '#2563eb'),
            dot: statusVariant(cpuPct, cpuWarn, cpuCrit),
            tag: `${metric.cpu.cores} 核`,
            sub: `用户态 ${metric.cpu.user_pct.toFixed(1)}% · 内核态 ${metric.cpu.sys_pct.toFixed(1)}%`,
          },
          {
            label: '内存使用率',
            value: `${memPct.toFixed(1)}%`,
            pct: Math.min(100, Math.max(0, memPct)),
            bar: barColor(memPct, memWarn, memCrit, '#059669'),
            dot: statusVariant(memPct, memWarn, memCrit),
            tag: `Swap ${metric.memory.swap_pct.toFixed(0)}%`,
            sub: `${metric.memory.used_mb.toFixed(0)} / ${metric.memory.total_mb.toFixed(0)} MB`,
          },
          {
            label: '根分区 /',
            value: `${diskPct.toFixed(1)}%`,
            pct: Math.min(100, Math.max(0, diskPct)),
            bar: barColor(diskPct, diskWarn, diskCrit, '#0284c7'),
            dot: statusVariant(diskPct, diskWarn, diskCrit),
            tag: `可用 ${metric.disk.root_avail_gb.toFixed(1)} GB`,
            sub: `${metric.disk.root_used_gb.toFixed(1)} / ${metric.disk.root_total_gb.toFixed(1)} GB`,
          },
          {
            label: '系统负载 (1m)',
            value: metric.cpu.load_1m.toFixed(2),
            pct: loadRatio,
            bar: barColor(loadRatio, 75, 95, '#059669'),
            dot: statusVariant(loadRatio, 75, 95),
            tag: loadRatio >= 95 ? '过载' : loadRatio >= 75 ? '偏高' : '平稳',
            sub: `5m ${metric.cpu.load_5m.toFixed(2)} · 15m ${metric.cpu.load_15m.toFixed(2)}`,
          },
        ]
      })()
    : []

  return (
    <div className="space-y-4">
      {/* 页面主标题区 */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-semibold tracking-tight hl-text-primary">系统概览</h1>
            <span
              className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium hl-border ${
                inotifyActive
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : 'hl-text-muted'
              }`}
            >
              <StatusDot
                variant={inotifyActive ? 'success' : 'warning'}
                isPulsing={inotifyActive}
                label={inotifyActive ? 'inotify 实时守护在线' : 'inotify 未启用'}
              />
              <span>
                {inotifyActive
                  ? `inotify 实时守护在线${inotifyCount ? ` · ${inotifyCount} 项受控` : ''}`
                  : 'inotify 守护未启用'}
              </span>
            </span>
          </div>
          <p className="mt-1 text-sm hl-text-muted tabular-nums">
            {metric
              ? `${metric.host.hostname} (${metric.host.ip}) · ${metric.host.os} · 内核 ${metric.host.kernel} · 运行 ${formatUptime(metric.host.uptime_sec)} · 采集耗时 ${metric.duration_ms} ms`
              : `正在连接节点 ${selectedNodeId} 采集系统指标...`}
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          <Button
            label="查看引擎详情"
            variant="secondary"
            size="md"
            isDisabled={!metric}
            onClick={openMetricsInspector}
            icon={<Terminal className="h-4 w-4" />}
          />
          <Button
            label={refreshing ? '采集中...' : '立即采样'}
            variant="primary"
            size="md"
            isLoading={refreshing}
            onClick={onRefresh}
            icon={<RefreshCw className="h-4 w-4" />}
          />
        </div>
      </div>

      {/* 性能阈值越界预警（仅真实超阈值时展示） */}
      {thresholdAlerts.length > 0 && (
        <Banner
          status={hasCritAlert ? 'error' : 'warning'}
          container="card"
          title="主机性能指标超出设定阈值"
          description={thresholdAlerts.map((a) => a.message).join('；')}
        />
      )}

      {/* 4 列 KPI 卡片（34px 粗体数字 + 4px 细进度条） */}
      <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {!metric
          ? [0, 1, 2, 3].map((i) => (
              <div key={i} className="hl-panel space-y-3 p-4">
                <Skeleton height={16} width="50%" index={i} />
                <Skeleton height={34} width="65%" index={i + 1} />
                <Skeleton height={14} width="80%" index={i + 2} />
              </div>
            ))
          : kpiCards.map((card) => (
              <div key={card.label} className="hl-panel flex flex-col justify-between px-5 py-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium hl-text-secondary">{card.label}</span>
                  <span className="inline-flex items-center gap-1.5 text-[13px] tabular-nums hl-text-muted">
                    <StatusDot variant={card.dot} label={card.tag} />
                    <span>{card.tag}</span>
                  </span>
                </div>

                <div className="mt-2.5 text-[34px] font-bold leading-none tracking-tight tabular-nums hl-text-primary">
                  {card.value}
                </div>

                <div className="mt-2 truncate text-[13px] tabular-nums hl-text-muted" title={card.sub}>
                  {card.sub}
                </div>

                <div className="mt-3 h-1 w-full overflow-hidden rounded-full hl-track">
                  <div
                    className="h-full rounded-full transition-[width] duration-300"
                    style={{
                      width: `${Math.max(2, Math.min(100, card.pct))}%`,
                      backgroundColor: card.bar,
                    }}
                  />
                </div>
              </div>
            ))}
      </section>

      {/* 时间窗控制条 */}
      <section className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="text-base font-semibold hl-text-primary">实时趋势监控</h2>
            <SegmentedControl
              label="选择历史监控时间窗"
              size="md"
              value={activeSegment}
              onChange={handleSegmentChange}
            >
              <SegmentedControlItem value="15m" label="近 15 分钟" />
              <SegmentedControlItem value="1h" label="近 1 小时" />
              <SegmentedControlItem value="6h" label="近 6 小时" />
              <SegmentedControlItem value="24h" label="近 24 小时" />
              <SegmentedControlItem value="custom" label="自定义" />
            </SegmentedControl>
          </div>
          <span className="text-[13px] tabular-nums hl-text-muted">{spanDesc}</span>
        </div>

        {showCustom && (
          <div className="hl-panel flex flex-wrap items-center gap-3 px-4 py-3 text-sm">
            <span className="font-medium hl-text-secondary">自定义时间段：</span>
            <input
              type="datetime-local"
              aria-label="开始时间"
              value={customStart}
              onChange={(e) => setCustomStart(e.target.value)}
              className="rounded-lg border px-3 py-1.5 text-sm tabular-nums hl-border hl-text-primary bg-transparent"
            />
            <span className="hl-text-muted">至</span>
            <input
              type="datetime-local"
              aria-label="结束时间"
              value={customEnd}
              onChange={(e) => setCustomEnd(e.target.value)}
              className="rounded-lg border px-3 py-1.5 text-sm tabular-nums hl-border hl-text-primary bg-transparent"
            />
            <Button label="应用查询" variant="primary" size="md" onClick={applyCustomRange} />
          </div>
        )}
      </section>

      {/* 2×2 趋势图 */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {[
          {
            title: 'CPU 利用率 (%)',
            meta: metric ? `当前 ${metric.cpu.usage_pct.toFixed(1)}% · ${metric.cpu.cores} 核` : '--',
            option: cpuChart,
          },
          {
            title: '内存占用量 (MB)',
            meta: metric
              ? `当前 ${metric.memory.used_mb.toFixed(0)} / ${metric.memory.total_mb.toFixed(0)} MB`
              : '--',
            option: memChart,
          },
          {
            title: '网卡实时带宽 (KB/s)',
            meta: metric
              ? `入站 ${metric.network.rx_kbs.toFixed(1)} · 出站 ${metric.network.tx_kbs.toFixed(1)} KB/s`
              : '--',
            option: netChart,
          },
          {
            title: '系统磁盘 I/O (KB/s)',
            meta: metric
              ? `读取 ${metric.disk.read_kbs.toFixed(1)} · 写入 ${metric.disk.write_kbs.toFixed(1)} KB/s`
              : '--',
            option: diskIoChart,
          },
        ].map((chart) => (
          <div key={chart.title} className="hl-panel px-5 py-3.5">
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Activity className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
                <h3 className="text-base font-semibold hl-text-primary">{chart.title}</h3>
              </div>
              <span className="text-[13px] tabular-nums hl-text-muted">{chart.meta}</span>
            </div>
            {points.length === 0 ? (
              <div className="flex h-[156px] items-center justify-center">
                <EmptyState
                  isCompact
                  title="当前时间窗暂无采样数据"
                  description="可点击右上角“立即采样”或切换更长的时间范围"
                />
              </div>
            ) : (
              <EChartBox option={chart.option} height={156} />
            )}
          </div>
        ))}
      </section>

      {/* 底部服务状态与受控端点探活（仅在后端返回非空 hosted_endpoints 时展示受控服务探活列） */}
      {endpoints.length > 0 ? (
        <section className="hl-panel grid grid-cols-1 divide-y lg:grid-cols-12 lg:divide-x lg:divide-y-0 hl-divider">
          <div className="px-5 py-3.5 lg:col-span-7">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Globe className="h-[18px] w-[18px] text-emerald-600 dark:text-emerald-400" />
                <h3 className="text-base font-semibold hl-text-primary">受控服务 HTTP 探活</h3>
              </div>
              <span className="text-[13px] hl-text-muted">
                纯 Rust 只读探测 · {endpoints.length} 项
              </span>
            </div>

            <div className="divide-y hl-divider">
              {endpoints.map((ep) => (
                <div
                  key={`${ep.name}-${ep.url}`}
                  className="flex items-center justify-between gap-3 py-2 text-sm"
                >
                  <div className="flex min-w-0 items-baseline gap-2.5">
                    <span className="shrink-0 font-medium hl-text-primary">{ep.name}</span>
                    <span className="truncate hl-mono text-[13px] hl-text-muted">{ep.url}</span>
                  </div>
                  <div className="flex shrink-0 items-center gap-4 tabular-nums">
                    <span className="text-[13px] hl-text-muted">{ep.latency_ms.toFixed(1)} ms</span>
                    <span
                      className={`inline-flex items-center gap-1.5 text-[13px] font-medium ${
                        ep.healthy
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-red-600 dark:text-red-400'
                      }`}
                    >
                      <StatusDot
                        variant={ep.healthy ? 'success' : 'error'}
                        label={`HTTP ${ep.http_code}`}
                      />
                      <span>HTTP {ep.http_code}</span>
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="px-5 py-3.5 lg:col-span-5">
            <div className="mb-2 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Server className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
                <h3 className="text-base font-semibold hl-text-primary">系统核心服务</h3>
              </div>
              <span className="text-[13px] tabular-nums hl-text-muted">
                进程 {metric?.processes.total ?? '--'}（运行 {metric?.processes.running ?? 0} / 僵尸{' '}
                {metric?.processes.zombie ?? 0}）
              </span>
            </div>

            <div className="divide-y hl-divider">
              {(metric?.services ?? []).map((svc) => {
                const active = svc.status === 'active'
                return (
                  <div
                    key={svc.name}
                    className="flex items-center justify-between py-1.5 text-sm"
                  >
                    <div className="flex items-center gap-2">
                      <StatusDot
                        variant={active ? 'success' : 'error'}
                        label={`${svc.name} ${svc.status}`}
                      />
                      <span className="hl-mono font-medium hl-text-primary">{svc.name}</span>
                    </div>
                    <span
                      className={`text-[13px] ${
                        active
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-red-600 dark:text-red-400'
                      }`}
                    >
                      {active ? '运行中' : svc.status}
                    </span>
                  </div>
                )
              })}
            </div>
          </div>
        </section>
      ) : (
        <section className="hl-panel grid grid-cols-1 divide-y lg:grid-cols-12 lg:divide-x lg:divide-y-0 hl-divider">
          <div className="px-5 py-3.5 lg:col-span-8">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Server className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
                <h3 className="text-base font-semibold hl-text-primary">系统核心服务</h3>
              </div>
              <span className="text-[13px] tabular-nums hl-text-muted">
                进程总数 {metric?.processes.total ?? '--'}（运行 {metric?.processes.running ?? 0} / 休眠{' '}
                {metric?.processes.sleeping ?? 0} / 僵尸 {metric?.processes.zombie ?? 0}）
              </span>
            </div>

            {(metric?.services ?? []).length === 0 ? (
              <div className="py-3 text-sm hl-text-muted">暂无已配置的系统服务状态记录</div>
            ) : (
              <div className="grid grid-cols-1 gap-x-8 divide-y sm:grid-cols-2 sm:divide-y-0 hl-divider">
                {(metric?.services ?? []).map((svc) => {
                  const active = svc.status === 'active'
                  return (
                    <div
                      key={svc.name}
                      className="flex items-center justify-between border-b py-2 text-sm last:border-b-0 sm:border-b hl-divider"
                    >
                      <div className="flex items-center gap-2">
                        <StatusDot
                          variant={active ? 'success' : 'error'}
                          label={`${svc.name} ${svc.status}`}
                        />
                        <span className="hl-mono font-medium hl-text-primary">{svc.name}</span>
                      </div>
                      <span
                        className={`text-[13px] ${
                          active
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-red-600 dark:text-red-400'
                        }`}
                      >
                        {active ? '运行中' : svc.status}
                      </span>
                    </div>
                  )
                })}
              </div>
            )}
          </div>

          <div className="flex flex-col justify-between px-5 py-3.5 lg:col-span-4">
            <div>
              <div className="mb-2 flex items-center gap-2">
                <Radar className="h-[18px] w-[18px] text-emerald-600 dark:text-emerald-400" />
                <h3 className="text-base font-semibold hl-text-primary">实时内核守护与探活</h3>
              </div>
              <div className="space-y-2 text-sm">
                <div className="flex items-center justify-between">
                  <span className="hl-text-secondary">inotify 文件完整性守护</span>
                  <span
                    className={`inline-flex items-center gap-1.5 text-[13px] font-medium ${
                      inotifyActive
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : 'hl-text-muted'
                    }`}
                  >
                    <StatusDot
                      variant={inotifyActive ? 'success' : 'warning'}
                      label={inotifyActive ? '在线' : '未启用'}
                    />
                    <span>{inotifyActive ? '实时在线' : '未启用'}</span>
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="hl-text-secondary">采集模式</span>
                  <span className="hl-mono text-[13px] hl-text-primary">零子进程 /proc</span>
                </div>
              </div>
            </div>

            <p className="mt-3 text-[13px] leading-relaxed hl-text-muted">
              受控服务 HTTP 探活当前未配置，可在 <span className="hl-mono">config.yaml</span> 的{' '}
              <span className="hl-mono">monitored_endpoints</span> 中按需添加。
            </p>
          </div>
        </section>
      )}
    </div>
  )
}
