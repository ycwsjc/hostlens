import { useMemo, useState } from 'react'
import {
  Button,
  EmptyState,
  ProgressBar,
  SegmentedControl,
  SegmentedControlItem,
} from '../astryx'
import { Cpu, HardDrive, Network, RefreshCw, Terminal } from 'lucide-react'
import type { EngineInspectPayload, HealthInfo, MetricSnapshot } from '../types'

interface ProcessesViewProps {
  metric: MetricSnapshot | null
  health: HealthInfo | null
  selectedNodeId: string
  refreshing: boolean
  onRefresh: () => void
  onInspect: (payload: EngineInspectPayload) => void
}

export function ProcessesView({
  metric,
  health,
  selectedNodeId,
  refreshing,
  onRefresh,
  onInspect,
}: ProcessesViewProps) {
  const [sortBy, setSortBy] = useState<'cpu' | 'mem'>('mem')

  const displayedProcesses = useMemo(() => {
    if (!metric) return []
    if (sortBy === 'mem') {
      if (metric.top_mem_processes && metric.top_mem_processes.length > 0) {
        return metric.top_mem_processes
      }
      return [...(metric.top_processes ?? [])].sort((a, b) => b.mem_pct - a.mem_pct)
    }
    return metric.top_processes ?? []
  }, [metric, sortBy])

  const listeningPorts = metric?.listening_ports ?? []
  const partitions = metric?.disk.partitions ?? []

  const openInspector = () => {
    if (!metric) return
    const rssKb = metric.collector_rss_kb ?? metric.self_rss_kb ?? health?.rss_kb
    onInspect({
      title: `进程与网络端口采集明细 (${selectedNodeId})`,
      engine: metric.engine || health?.engine || 'Rust Native /proc Collector',
      source: '/proc/[pid]/stat · /proc/net/{tcp,tcp6,udp,udp6} · /proc/mounts + statvfs',
      duration_ms: metric.duration_ms,
      timestamp: metric.collected_at,
      version: health?.version,
      rss_label: rssKb ? `${(rssKb / 1024).toFixed(1)} MB` : undefined,
      raw: {
        processes: metric.processes,
        top_processes: metric.top_processes,
        top_mem_processes: metric.top_mem_processes,
        listening_ports: metric.listening_ports,
        partitions: metric.disk.partitions,
      },
    })
  }

  return (
    <div className="space-y-4">
      {/* 页面主标题 */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight hl-text-primary">进程与网络</h1>
          <p className="mt-0.5 text-sm hl-text-muted tabular-nums">
            {metric
              ? `当前节点共 ${metric.processes.total} 个进程（运行 ${metric.processes.running} / 休眠 ${metric.processes.sleeping} / 僵尸 ${metric.processes.zombie}），纯 Rust 解析监听 ${listeningPorts.length} 个网络端口`
              : '正在加载进程排行与网络监听数据...'}
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-2.5">
          <Button
            label="查看采样数据"
            variant="secondary"
            size="md"
            isDisabled={!metric}
            onClick={openInspector}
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

      {/* Top 8 进程资源排行（支持按 CPU / 按内存切换） */}
      <section className="hl-panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3.5 hl-divider">
          <div className="flex items-center gap-2">
            <Cpu className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
            <h2 className="text-base font-semibold hl-text-primary">Top 8 进程资源排行</h2>
            <span className="text-[13px] hl-text-muted">
              （{sortBy === 'mem' ? '按常驻内存 %MEM 降序' : '按 CPU 使用率 %CPU 降序'}）
            </span>
          </div>

          <SegmentedControl
            label="进程排序方式"
            size="md"
            value={sortBy}
            onChange={(val) => setSortBy(val as 'cpu' | 'mem')}
          >
            <SegmentedControlItem value="cpu" label="按 CPU 排序" />
            <SegmentedControlItem value="mem" label="按内存排序" />
          </SegmentedControl>
        </div>

        {displayedProcesses.length === 0 ? (
          <div className="p-8">
            <EmptyState
              isCompact
              title="暂无进程排行数据"
              description="请点击右上角“立即采样”获取主机实时进程列表"
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b text-[13px] hl-divider hl-text-muted">
                  <th className="py-2.5 pl-5 pr-3 font-medium">PID</th>
                  <th className="py-2.5 pr-3 font-medium">运行用户</th>
                  <th className="py-2.5 pr-3 font-medium">进程名</th>
                  <th className="py-2.5 pr-4 font-medium">完整命令行</th>
                  <th className="py-2.5 pr-4 text-right font-medium">CPU 占比</th>
                  <th className="py-2.5 pl-2 pr-5 text-right font-medium">内存占比</th>
                </tr>
              </thead>
              <tbody className="divide-y hl-divider">
                {displayedProcesses.map((proc) => {
                  const highCpu = proc.cpu_pct >= 50
                  const warnCpu = proc.cpu_pct >= 20 && proc.cpu_pct < 50
                  const highMem = proc.mem_pct >= 15
                  return (
                    <tr key={`${sortBy}-${proc.pid}-${proc.comm}`} className="hl-row-hover">
                      <td className="whitespace-nowrap py-2 pl-5 pr-3 hl-mono text-[13px] tabular-nums hl-text-muted">
                        {proc.pid}
                      </td>
                      <td className="whitespace-nowrap py-2 pr-3 text-sm hl-text-secondary">
                        {proc.user}
                      </td>
                      <td className="whitespace-nowrap py-2 pr-3 font-medium hl-text-primary">
                        {proc.comm}
                      </td>
                      <td
                        className="max-w-[440px] truncate py-2 pr-4 hl-mono text-[13px] hl-text-muted"
                        title={proc.command}
                      >
                        {proc.command}
                      </td>
                      <td
                        className={`whitespace-nowrap py-2 pr-4 text-right hl-mono text-sm tabular-nums ${
                          highCpu
                            ? 'font-semibold text-red-600 dark:text-red-400'
                            : warnCpu
                              ? 'font-semibold text-amber-600 dark:text-amber-400'
                              : 'hl-text-secondary'
                        }`}
                      >
                        {proc.cpu_pct.toFixed(1)}%
                      </td>
                      <td className="whitespace-nowrap py-2 pl-2 pr-5 text-right">
                        <div className="inline-flex items-center justify-end gap-2.5 tabular-nums">
                          <div className="hidden h-1.5 w-16 overflow-hidden rounded-full hl-track sm:block">
                            <div
                              className="h-full rounded-full"
                              style={{
                                width: `${Math.min(100, Math.max(2, proc.mem_pct * 3))}%`,
                                backgroundColor: highMem ? '#2563eb' : '#64748b',
                              }}
                            />
                          </div>
                          <span
                            className={`w-12 text-right hl-mono text-sm ${
                              highMem
                                ? 'font-semibold text-blue-700 dark:text-blue-400'
                                : 'hl-text-secondary'
                            }`}
                          >
                            {proc.mem_pct.toFixed(1)}%
                          </span>
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 下半区 2 列：纯 Rust /proc/net 监听端口表 + 物理磁盘分区表 */}
      <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* TCP/UDP 监听端口表 */}
        <div className="hl-panel overflow-hidden lg:col-span-7">
          <div className="flex items-center justify-between border-b px-5 py-3.5 hl-divider">
            <div className="flex items-center gap-2">
              <Network className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
              <h2 className="text-base font-semibold hl-text-primary">TCP / UDP 监听端口</h2>
            </div>
            <span className="text-[13px] hl-mono tabular-nums hl-text-muted">
              /proc/net · {listeningPorts.length} 项
            </span>
          </div>

          {listeningPorts.length === 0 ? (
            <div className="p-8">
              <EmptyState
                isCompact
                title="暂无监听端口数据"
                description="等待后台完成下一次网络端口采样"
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b text-[13px] hl-divider hl-text-muted">
                    <th className="py-2.5 pl-5 pr-3 font-medium">协议</th>
                    <th className="py-2.5 pr-3 font-medium">监听地址</th>
                    <th className="py-2.5 pr-3 font-medium">端口</th>
                    <th className="py-2.5 pr-3 font-medium">关联进程</th>
                    <th className="py-2.5 pr-5 text-right font-medium">PID</th>
                  </tr>
                </thead>
                <tbody className="divide-y hl-divider">
                  {listeningPorts.map((lp, idx) => (
                    <tr
                      key={`${lp.proto}-${lp.local_addr}-${lp.pid}-${idx}`}
                      className="hl-row-hover"
                    >
                      <td className="whitespace-nowrap py-2 pl-5 pr-3">
                        <span className="rounded bg-slate-100 px-2 py-0.5 hl-mono text-xs font-medium text-slate-700 dark:bg-slate-800 dark:text-slate-300">
                          {lp.proto.toUpperCase()}
                        </span>
                      </td>
                      <td
                        className="max-w-[180px] truncate py-2 pr-3 hl-mono text-[13px] hl-text-secondary"
                        title={lp.local_addr}
                      >
                        {lp.local_addr}
                      </td>
                      <td className="whitespace-nowrap py-2 pr-3 hl-mono text-sm font-semibold tabular-nums hl-text-primary">
                        {lp.port}
                      </td>
                      <td className="max-w-[150px] truncate py-2 pr-3 font-medium hl-text-primary">
                        {lp.process || '--'}
                      </td>
                      <td className="whitespace-nowrap py-2 pr-5 text-right hl-mono text-[13px] tabular-nums hl-text-muted">
                        {lp.pid > 0 ? lp.pid : '--'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* 物理磁盘分区表 */}
        <div className="hl-panel overflow-hidden lg:col-span-5">
          <div className="flex items-center justify-between border-b px-5 py-3.5 hl-divider">
            <div className="flex items-center gap-2">
              <HardDrive className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
              <h2 className="text-base font-semibold hl-text-primary">物理磁盘分区</h2>
            </div>
            <span className="text-[13px] hl-mono hl-text-muted">statvfs</span>
          </div>

          {partitions.length === 0 ? (
            <div className="p-8">
              <EmptyState
                isCompact
                title="暂无磁盘分区数据"
                description="等待后台完成主机存储采样"
              />
            </div>
          ) : (
            <div className="divide-y hl-divider">
              {partitions.map((part) => (
                <div key={part.mount} className="space-y-1.5 px-5 py-3">
                  <div className="flex items-baseline justify-between gap-2">
                    <div className="flex min-w-0 items-baseline gap-2">
                      <span className="text-sm font-semibold hl-text-primary">{part.mount}</span>
                      <span className="truncate hl-mono text-[13px] hl-text-muted" title={part.device}>
                        {part.device}
                      </span>
                    </div>
                    <span className="shrink-0 text-sm tabular-nums hl-text-secondary">
                      {part.used_gb.toFixed(2)} / {part.total_gb.toFixed(2)} GB
                    </span>
                  </div>

                  <ProgressBar
                    label={`分区 ${part.mount} 使用率`}
                    isLabelHidden
                    hasValueLabel
                    value={Math.min(100, Math.max(0, part.used_pct))}
                    max={100}
                    variant={
                      part.used_pct >= 85
                        ? 'error'
                        : part.used_pct >= 70
                          ? 'warning'
                          : 'accent'
                    }
                  />

                  <div className="flex items-center justify-between text-[13px] tabular-nums hl-text-muted">
                    <span>可用空间 {part.avail_gb.toFixed(2)} GB</span>
                    <span>已用 {part.used_pct.toFixed(1)}%</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  )
}
