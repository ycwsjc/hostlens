import { useMemo, useState } from 'react'
import {
  AlertDialog,
  Button,
  CodeBlock,
  EmptyState,
  Skeleton,
  StatusDot,
} from '../astryx'
import {
  AlertTriangle,
  FileWarning,
  KeyRound,
  Lock,
  Radar,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  UserX,
  Wrench,
  X,
} from 'lucide-react'
import { ProcessTree } from './ProcessTree'
import type {
  DetectorResult,
  EngineInspectPayload,
  FimRealtimeEvent,
  Finding,
  HealthInfo,
  RemediationAction,
  SecurityScanResult,
} from '../types'

interface SecurityViewProps {
  scan: SecurityScanResult | null
  health: HealthInfo | null
  fimEvents: FimRealtimeEvent[]
  onDismissFimEvents: () => void
  scanning: boolean
  onScan: () => void
  onRemediate: (type: string, target: string) => Promise<void>
  remediatingKey: string | null
  onInspect: (payload: EngineInspectPayload) => void
}

interface PendingRemediation {
  findingTitle: string
  severity: Finding['severity']
  action: RemediationAction
}

const DETECTOR_ICONS: Record<string, typeof ShieldAlert> = {
  abnormal_login: Lock,
  backdoor_users: UserX,
  reverse_shell: Terminal,
  privilege_escalation: KeyRound,
  malicious_processes: ShieldAlert,
  file_integrity: FileWarning,
}

const DETECTOR_SHORT_NAMES: Record<string, string> = {
  abnormal_login: '异常登录爆破',
  backdoor_users: '后门与持久化',
  reverse_shell: '反弹 Shell 链',
  privilege_escalation: '本地提权风险',
  malicious_processes: '异常伪装进程',
  file_integrity: '文件完整性',
}

const SEVERITY_STYLE: Record<
  Finding['severity'],
  { label: string; className: string }
> = {
  critical: {
    label: '严重',
    className: 'bg-red-600/12 text-red-700 dark:bg-red-500/20 dark:text-red-300',
  },
  high: {
    label: '高危',
    className: 'bg-amber-600/12 text-amber-800 dark:bg-amber-500/20 dark:text-amber-300',
  },
  medium: {
    label: '中危',
    className: 'bg-orange-600/12 text-orange-800 dark:bg-orange-500/20 dark:text-orange-300',
  },
  low: {
    label: '低危',
    className: 'bg-slate-500/12 text-slate-700 dark:bg-slate-400/20 dark:text-slate-300',
  },
  info: {
    label: '信息',
    className: 'bg-blue-500/10 text-blue-700 dark:bg-blue-400/20 dark:text-blue-300',
  },
}

const EVIDENCE_LABELS: Record<string, string> = {
  ip: '来源 IP 地址',
  attempts: '认证失败次数',
  threshold: '触发告警阈值',
  users: '尝试登录账号',
  blocked: '防火墙封禁状态',
  user: '运行用户',
  uid: '用户 UID',
  gid: '用户组 GID',
  home: '主目录路径',
  shell: '登录 Shell',
  shadow_field: '口令哈希状态',
  file: '关联文件路径',
  key_comment: '公钥备注标识',
  line: '命中行号',
  rule: '命中规则内容',
  rule_id: '命中规则 ID',
  rule_name: '命中规则名称',
  matched_pattern: '匹配正则特征',
  pid: '进程 PID',
  ppid: '父进程 PPID',
  comm: '进程名',
  exe: '可执行路径',
  cmdline: '完整命令行',
  socket: '网络套接字',
  inode: '套接字 Inode',
  local_addr: '本地地址',
  remote_addr: '远端地址',
  fd_redirect: '套接字重定向',
  reason: '风险判定依据',
  path: '受控文件路径',
  permissions: '文件权限位',
  owner: '文件属主',
  mtime: '最后修改时间',
  expected_perm: '基线权限',
  actual_perm: '当前权限',
  detect_ms: '检测耗时',
}

const WIDE_EVIDENCE_KEYS = new Set([
  'rule',
  'reason',
  'fd_redirect',
  'matched_pattern',
  'cmdline',
])

const ACTION_CONSEQUENCE: Record<string, string> = {
  block_ip: '将通过防火墙添加阻断规则拦截该来源 IP（内置本机全部网卡 IP 与网关保护防自锁）。',
  unblock_ip: '将从防火墙中移除该来源 IP 的阻断规则并恢复访问。',
  kill_process: '将向目标进程发送 SIGKILL 强制终止（内置核心系统进程与自身 PID 保护）。',
  lock_user: '将锁定目标账号密码与登录权限，阻止后续 SSH 与本地登录。',
  remove_backdoor_user: '将清理/锁定该异常后门账号并消除其登录权限。',
  remove_user: '将删除该测试/异常账号及其主目录配置。',
  clean_backdoor_sshkey: '将清理 authorized_keys 中的异常公钥条目并恢复 600 权限。',
  strip_suid: '将移除该文件的 SUID/SGID 特殊权限位（chmod u-s,g-s）。',
  remove_demo_sudoers: '将移除异常的 NOPASSWD sudoers 配置片段。',
  restore_file: '将使用 SHA-256 基线备份覆盖恢复该受控文件。',
  accept_baseline: '将确认当前文件内容为合法变更，并更新 SHA-256 基线记录。',
}

const FEED_ORDER: Record<string, number> = {
  abnormal_login: 1,
  backdoor_users: 2,
  reverse_shell: 3,
  file_integrity: 4,
  privilege_escalation: 5,
  malicious_processes: 6,
}

const TRIGGER_LABELS: Record<string, string> = {
  auto: '定时巡检',
  manual: '手动触发',
  startup: '启动初始化',
  init: '启动初始化',
  remediate: '处置后复检',
  demo: '安全演练模拟',
  demo_simulate: '安全演练模拟',
  demo_cleanup: '清理后复检',
  sentinel: '后台巡检',
  inotify: 'inotify 实时触发',
  agent: '远程节点上报',
}

const FIM_EVENT_LABELS: Record<string, string> = {
  MODIFY: '内容篡改',
  ATTRIB: '权限/属性变更',
  DELETE: '文件删除',
  MOVE: '文件移动/替换',
  CREATE: '新增文件',
}

function buildEvidenceItems(ev: Record<string, unknown>) {
  const excluded = new Set(['sample_log', 'expected_hash', 'actual_hash'])
  const items: Array<{ key: string; label: string; value: string; wide: boolean }> = []

  const hasPermPair =
    ev.expected_perm !== undefined &&
    ev.actual_perm !== undefined &&
    String(ev.expected_perm) !== '' &&
    String(ev.actual_perm) !== ''

  for (const [k, rawVal] of Object.entries(ev)) {
    if (excluded.has(k) || rawVal === '' || rawVal === null || rawVal === undefined) continue
    if (hasPermPair && k === 'actual_perm') continue

    if (hasPermPair && k === 'expected_perm') {
      const exp = String(ev.expected_perm)
      const act = String(ev.actual_perm)
      items.push({
        key: 'perm_change',
        label: '权限变化',
        value: exp === act ? `${exp}（未变更）` : `${exp} → ${act}`,
        wide: false,
      })
      continue
    }

    let formatted = String(rawVal)
    if (k === 'blocked') {
      formatted = rawVal === true || rawVal === 'true' ? '已封禁' : '未封禁'
    } else if (k === 'attempts' || k === 'threshold') {
      formatted = `${formatted} 次`
    } else if (k === 'detect_ms') {
      formatted = `${formatted} ms`
    } else if (k === 'shadow_field' && formatted === '<empty>') {
      formatted = '空口令（高危）'
    } else if (Array.isArray(rawVal)) {
      formatted = rawVal.join(', ')
    }

    items.push({
      key: k,
      label: EVIDENCE_LABELS[k] || k,
      value: formatted,
      wide: WIDE_EVIDENCE_KEYS.has(k) || formatted.length > 52,
    })
  }

  return items
}

export function SecurityView({
  scan,
  health,
  fimEvents,
  onDismissFimEvents,
  scanning,
  onScan,
  onRemediate,
  remediatingKey,
  onInspect,
}: SecurityViewProps) {
  const [selectedModule, setSelectedModule] = useState<string>('all')
  const [pendingAction, setPendingAction] = useState<PendingRemediation | null>(null)

  const score = scan?.score ?? 100
  const isSafe = score >= 90 && (scan?.total_findings ?? 0) === 0
  const detectors = scan?.detectors ?? []
  const inotifyActive = health?.fim_watcher_active ?? health?.inotify_active ?? true

  const isDetectorRisky = (det: DetectorResult) =>
    det.status !== 'ok' || det.findings.some((f) => f.severity !== 'low')

  const riskyCount = useMemo(
    () => detectors.filter((d) => isDetectorRisky(d)).length,
    [detectors]
  )

  const displayedDetectors = useMemo(() => {
    if (selectedModule === 'all') {
      return detectors
        .filter((d) => d.findings.length > 0)
        .sort((a, b) => (FEED_ORDER[a.detector] ?? 99) - (FEED_ORDER[b.detector] ?? 99))
    }
    return detectors.filter((d) => d.detector === selectedModule)
  }, [detectors, selectedModule])

  const confirmAndExecute = async () => {
    if (!pendingAction) return
    const { type, target } = pendingAction.action
    await onRemediate(type, target)
    setPendingAction(null)
  }

  const pendingKey = pendingAction
    ? `${pendingAction.action.type}:${pendingAction.action.target}`
    : ''
  const isConfirmBusy = pendingKey !== '' && remediatingKey === pendingKey

  const openDetectorInspector = (det: DetectorResult) => {
    onInspect({
      title: det.title,
      engine: det.engine || health?.engine || 'Rust Native HIDS Engine',
      source: det.source || det.command || det.script || `hostlens_engine::detectors::${det.detector}`,
      duration_ms: det.duration_ms,
      timestamp: det.checked_at,
      version: health?.version,
      rss_label: health?.rss_kb ? `${(health.rss_kb / 1024).toFixed(1)} MB` : undefined,
      raw: det,
    })
  }

  const renderEvidence = (finding: Finding) => {
    const ev = finding.evidence || {}
    const expectedHash = typeof ev.expected_hash === 'string' ? ev.expected_hash : ''
    const actualHash = typeof ev.actual_hash === 'string' ? ev.actual_hash : ''
    const sampleLog = typeof ev.sample_log === 'string' ? ev.sample_log : ''
    const items = buildEvidenceItems(ev)

    return (
      <div className="mt-3 space-y-2.5">
        {items.length > 0 && (
          <div className="hl-inset px-3.5 py-2.5">
            <dl className="grid grid-cols-1 gap-x-8 gap-y-1.5 md:grid-cols-2">
              {items.map((item) => (
                <div
                  key={item.key}
                  className={`flex items-start gap-3 text-[13px] leading-snug ${
                    item.wide ? 'md:col-span-2' : ''
                  }`}
                >
                  <dt className="w-[104px] shrink-0 font-medium hl-text-muted">{item.label}</dt>
                  <dd className="min-w-0 flex-1 break-all hl-mono hl-text-primary">{item.value}</dd>
                </div>
              ))}
            </dl>
          </div>
        )}

        {(expectedHash || actualHash) && (
          <div className="hl-inset p-3.5">
            <div className="mb-2 text-[13px] font-semibold hl-text-primary">
              SHA-256 哈希基线对比（纯 Rust sha2 原生计算）
            </div>
            <div className="space-y-1.5 text-[13px] hl-mono">
              <div className="flex flex-col gap-1 sm:flex-row sm:items-start sm:gap-3">
                <span className="w-[88px] shrink-0 font-medium text-emerald-700 dark:text-emerald-400">
                  基线哈希
                </span>
                <span className="min-w-0 flex-1 break-all hl-text-primary">
                  {expectedHash || '--'}
                </span>
              </div>
              <div className="flex flex-col gap-1 sm:flex-row sm:items-start sm:gap-3">
                <span className="w-[88px] shrink-0 font-medium text-red-700 dark:text-red-400">
                  当前哈希
                </span>
                <span className="min-w-0 flex-1 break-all hl-text-primary">
                  {actualHash || '--'}
                </span>
              </div>
            </div>
          </div>
        )}

        {sampleLog && (
          <CodeBlock
            code={sampleLog}
            language="bash"
            size="md"
            hasCopyButton
            isWrapped
            maxHeight={130}
            title="关联日志摘录"
          />
        )}
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {/* 页面主标题 */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h1 className="text-2xl font-semibold tracking-tight hl-text-primary">入侵检测</h1>
            <span className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium hl-border hl-text-secondary">
              <StatusDot
                variant={inotifyActive ? 'success' : 'warning'}
                isPulsing={inotifyActive}
                label="inotify 内核监控状态"
              />
              <span>
                {inotifyActive ? 'inotify 内核级实时监听中' : 'inotify 实时监听未启用'}
              </span>
            </span>
          </div>
          <p className="mt-1 text-sm hl-text-muted">
            纯 Rust 零子进程 + YAML 规则驱动，毫秒级检测异常登录、后门账号、反弹 Shell 进程链、本地提权、伪装驻留与文件完整性
          </p>
        </div>

        <Button
          label={scanning ? '检查中...' : '全量安全检查'}
          variant="primary"
          size="md"
          isLoading={scanning}
          onClick={onScan}
          icon={<ScanSearch className="h-4 w-4" />}
        />
      </div>

      {/* 实时 inotify 毫秒级内核事件提示条 */}
      {fimEvents.length > 0 && (
        <section className="hl-panel overflow-hidden border-l-4 border-l-amber-500">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3 hl-divider">
            <div className="flex items-center gap-2.5">
              <Radar className="h-[18px] w-[18px] text-amber-600 dark:text-amber-400" />
              <span className="text-sm font-semibold hl-text-primary">
                inotify 实时内核文件监控捕获 {fimEvents.length} 条变更事件
              </span>
              <span className="rounded bg-amber-600/12 px-2 py-0.5 hl-mono text-xs font-semibold tabular-nums text-amber-800 dark:bg-amber-500/20 dark:text-amber-300">
                最新检测延迟 {fimEvents[0].detect_ms} ms
              </span>
            </div>

            <div className="flex items-center gap-2">
              <Button
                label="立即复检基线"
                variant="secondary"
                size="sm"
                isLoading={scanning}
                onClick={onScan}
              />
              <button
                type="button"
                aria-label="清空实时内核事件提示"
                onClick={onDismissFimEvents}
                className="inline-flex h-8 w-8 items-center justify-center rounded-md hl-text-muted hl-row-hover"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </div>

          <div className="divide-y hl-divider">
            {fimEvents.slice(0, 4).map((ev) => (
              <div
                key={ev.id}
                className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-5 py-2.5 text-sm"
              >
                <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                  <StatusDot variant="error" isPulsing label={ev.event_kind} />
                  <span className="rounded bg-red-600/12 px-2 py-0.5 hl-mono text-xs font-semibold text-red-700 dark:bg-red-500/20 dark:text-red-300">
                    {FIM_EVENT_LABELS[ev.event_kind] || ev.event_kind}
                  </span>
                  <span className="truncate hl-mono font-medium hl-text-primary" title={ev.path}>
                    {ev.path}
                  </span>
                  {ev.message && (
                    <span className="text-[13px] hl-text-secondary">{ev.message}</span>
                  )}
                </div>

                <div className="flex shrink-0 items-center gap-3 hl-mono text-xs tabular-nums hl-text-muted">
                  <span className="font-semibold text-amber-700 dark:text-amber-400">
                    {ev.detect_ms} ms
                  </span>
                  <span>{ev.detected_at.replace('T', ' ').slice(0, 19)}</span>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* 顶部健康分大字横栏 */}
      <section
        className={`hl-panel overflow-hidden border-l-4 px-5 py-4 ${
          isSafe ? 'border-l-emerald-600' : 'border-l-red-600'
        }`}
      >
        {!scan ? (
          <div className="flex items-center gap-6">
            <Skeleton width={96} height={42} />
            <div className="flex-1 space-y-2">
              <Skeleton width="45%" height={20} />
              <Skeleton width="65%" height={16} />
            </div>
          </div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-5">
            <div className="flex flex-wrap items-center gap-6">
              <div className="flex items-baseline gap-1.5 tabular-nums">
                <span
                  className={`text-4xl font-bold tracking-tight ${
                    isSafe
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : score >= 60
                        ? 'text-amber-600 dark:text-amber-400'
                        : 'text-red-600 dark:text-red-400'
                  }`}
                >
                  {score}
                </span>
                <span className="text-base font-medium hl-text-muted">/ 100</span>
              </div>

              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  {isSafe ? (
                    <ShieldCheck className="h-5 w-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                  ) : (
                    <AlertTriangle className="h-5 w-5 shrink-0 text-red-600 dark:text-red-400" />
                  )}
                  <h2 className="text-base font-semibold hl-text-primary">
                    {isSafe
                      ? '主机安全状态正常，6 项入侵检测基线全部通过'
                      : `检测到 ${scan.total_findings} 项活跃安全风险（${riskyCount}/${detectors.length} 模块告警），请及时核查处置`}
                  </h2>
                </div>
                <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm tabular-nums hl-text-secondary">
                  <span>严重：{scan.critical_count}</span>
                  <span>高危：{scan.high_count}</span>
                  <span className="font-medium text-blue-700 dark:text-blue-400">
                    全检耗时：{scan.duration_ms} ms
                  </span>
                  <span>触发方式：{TRIGGER_LABELS[scan.trigger] || scan.trigger}</span>
                  <span className="hl-text-muted">
                    最近检查：{scan.scanned_at ? scan.scanned_at.replace('T', ' ').slice(0, 19) : '--'}
                  </span>
                </div>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* 6 个检测模块横向状态切换条 */}
      {detectors.length > 0 && (
        <section className="hl-panel overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-2.5 hl-divider">
            <span className="text-sm font-semibold hl-text-primary">
              检测模块状态切换（点击模块筛选对应明细）
            </span>
            <button
              type="button"
              onClick={() => setSelectedModule('all')}
              className={`rounded-md px-3 py-1 text-[13px] font-medium transition ${
                selectedModule === 'all'
                  ? 'bg-blue-600/10 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300'
                  : 'hl-text-secondary hl-row-hover'
              }`}
            >
              全部模块 ({detectors.length})
            </button>
          </div>

          <div className="grid grid-cols-2 divide-y sm:grid-cols-3 lg:grid-cols-6 lg:divide-x lg:divide-y-0 hl-divider">
            {detectors.map((det) => {
              const hasRisk = isDetectorRisky(det)
              const active = selectedModule === det.detector
              const shortTitle = DETECTOR_SHORT_NAMES[det.detector] || det.title

              return (
                <button
                  key={det.detector}
                  type="button"
                  data-detector={det.detector}
                  data-risk={hasRisk ? '1' : '0'}
                  onClick={() =>
                    setSelectedModule((cur) => (cur === det.detector ? 'all' : det.detector))
                  }
                  className={`relative flex flex-col justify-between px-4 py-3 text-left transition ${
                    active
                      ? 'bg-blue-600/[0.06] dark:bg-blue-500/12'
                      : hasRisk
                        ? 'bg-red-500/[0.03] hover:bg-red-500/[0.06] dark:bg-red-500/[0.06] dark:hover:bg-red-500/10'
                        : 'hl-row-hover'
                  }`}
                >
                  <div className="flex items-center gap-2">
                    <StatusDot
                      variant={hasRisk ? 'error' : 'success'}
                      label={hasRisk ? '风险' : '安全通过'}
                    />
                    <span className="truncate text-sm font-semibold hl-text-primary">
                      {shortTitle}
                    </span>
                  </div>

                  <div className="mt-2 flex items-baseline justify-between gap-2 tabular-nums">
                    <span
                      className={`text-[13px] font-medium ${
                        hasRisk
                          ? 'text-red-600 dark:text-red-400'
                          : 'text-emerald-700 dark:text-emerald-400'
                      }`}
                    >
                      {hasRisk ? `风险 (${det.findings.length})` : '安全通过'}
                    </span>
                    <span className="hl-mono text-xs hl-text-muted">{det.duration_ms} ms</span>
                  </div>

                  {active && (
                    <span className="absolute inset-x-0 bottom-0 h-0.5 bg-blue-600 dark:bg-blue-400" />
                  )}
                </button>
              )
            })}
          </div>
        </section>
      )}

      {/* 下半区：干净态显示 6 项基线核验汇总表；告警态显示全宽单列风险证据工作台 */}
      {scan && selectedModule === 'all' && displayedDetectors.length === 0 ? (
        <section className="hl-panel overflow-hidden">
          <div className="flex items-center justify-between border-b px-5 py-3.5 hl-divider">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-[18px] w-[18px] text-emerald-600 dark:text-emerald-400" />
              <h2 className="text-base font-semibold hl-text-primary">6 项安全基线检查明细</h2>
            </div>
            <span className="text-[13px] text-emerald-700 dark:text-emerald-400">
              全部通过 · 0 活跃风险
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b text-[13px] hl-divider hl-text-muted">
                  <th className="py-2.5 pl-5 pr-4 font-medium">检测模块</th>
                  <th className="py-2.5 pr-4 font-medium">状态</th>
                  <th className="py-2.5 pr-4 font-medium">检查摘要</th>
                  <th className="py-2.5 pr-4 text-right font-medium">引擎耗时</th>
                  <th className="py-2.5 pr-5 text-right font-medium">检测报文</th>
                </tr>
              </thead>
              <tbody className="divide-y hl-divider">
                {detectors.map((det) => {
                  const IconComp = DETECTOR_ICONS[det.detector] || ShieldCheck
                  return (
                    <tr key={det.detector} className="hl-row-hover">
                      <td className="whitespace-nowrap py-3 pl-5 pr-4 font-medium hl-text-primary">
                        <div className="flex items-center gap-2.5">
                          <IconComp className="h-[18px] w-[18px] shrink-0 text-emerald-600 dark:text-emerald-400" />
                          <span>{det.title}</span>
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-3 pr-4">
                        <span className="inline-flex items-center gap-1.5 text-[13px] font-medium text-emerald-700 dark:text-emerald-400">
                          <StatusDot variant="success" label="安全通过" />
                          <span>安全通过</span>
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-sm hl-text-secondary">{det.summary}</td>
                      <td className="whitespace-nowrap py-3 pr-4 text-right hl-mono text-[13px] tabular-nums hl-text-muted">
                        {det.duration_ms} ms
                      </td>
                      <td className="whitespace-nowrap py-3 pr-5 text-right">
                        <button
                          type="button"
                          onClick={() => openDetectorInspector(det)}
                          className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[13px] font-medium hl-text-secondary hl-row-hover"
                        >
                          <Terminal className="h-4 w-4" />
                          <span>查看详情</span>
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <section className="space-y-4">
          {displayedDetectors.map((det) => {
            const IconComp = DETECTOR_ICONS[det.detector] || ShieldAlert
            const hasRisk = isDetectorRisky(det)

            return (
              <article key={det.detector} className="hl-panel overflow-hidden">
                {/* 模块头部 */}
                <div className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3.5 hl-divider">
                  <div className="flex min-w-0 items-center gap-3">
                    <IconComp
                      className={`h-5 w-5 shrink-0 ${
                        hasRisk
                          ? 'text-red-600 dark:text-red-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    />
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <h3 className="text-base font-semibold hl-text-primary">{det.title}</h3>
                        <span
                          className={`text-[13px] font-medium ${
                            hasRisk
                              ? 'text-red-600 dark:text-red-400'
                              : 'text-emerald-700 dark:text-emerald-400'
                          }`}
                        >
                          {hasRisk ? `检出 ${det.findings.length} 项风险` : '安全通过'}
                        </span>
                      </div>
                      <p className="text-sm hl-text-secondary">{det.summary}</p>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-3">
                    <span className="hl-mono text-[13px] tabular-nums hl-text-muted">
                      {det.duration_ms} ms
                    </span>
                    <button
                      type="button"
                      onClick={() => openDetectorInspector(det)}
                      className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[13px] font-medium hl-border hl-text-secondary hl-row-hover"
                    >
                      <Terminal className="h-4 w-4" />
                      <span>查看详情</span>
                    </button>
                  </div>
                </div>

                {/* 风险明细单列列表 */}
                {det.findings.length === 0 ? (
                  <div className="p-6">
                    <EmptyState
                      isCompact
                      title="该检测模块未发现异常"
                      description="当前系统状态完全符合安全基线要求"
                    />
                  </div>
                ) : (
                  <div className="divide-y hl-divider">
                    {det.findings.map((finding) => {
                      const actionKey = finding.action
                        ? `${finding.action.type}:${finding.action.target}`
                        : ''
                      const isBusy = remediatingKey === actionKey
                      const sev = SEVERITY_STYLE[finding.severity] || SEVERITY_STYLE.low

                      return (
                        <div key={finding.id} className="px-5 py-4">
                          <div className="flex flex-wrap items-start justify-between gap-4">
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2.5">
                                <span
                                  className={`shrink-0 rounded px-2 py-0.5 text-xs font-semibold ${sev.className}`}
                                >
                                  {sev.label}
                                </span>
                                {finding.rule_id && (
                                  <span className="shrink-0 rounded border px-1.5 py-0.5 hl-mono text-xs hl-border hl-text-muted">
                                    {finding.rule_id}
                                  </span>
                                )}
                                <h4 className="text-[15px] font-semibold leading-snug hl-text-primary">
                                  {finding.title}
                                </h4>
                              </div>
                              <p className="mt-1.5 text-sm leading-relaxed hl-text-secondary">
                                {finding.detail}
                              </p>
                            </div>

                            {finding.action && (
                              <div className="shrink-0">
                                <Button
                                  label={isBusy ? '处置中...' : finding.action.label}
                                  variant={
                                    finding.severity === 'low' ? 'secondary' : 'destructive'
                                  }
                                  size="md"
                                  isLoading={isBusy}
                                  isDisabled={remediatingKey !== null && !isBusy}
                                  onClick={() =>
                                    setPendingAction({
                                      findingTitle: finding.title,
                                      severity: finding.severity,
                                      action: finding.action!,
                                    })
                                  }
                                  icon={<Wrench className="h-4 w-4" />}
                                />
                              </div>
                            )}
                          </div>

                          {renderEvidence(finding)}

                          {finding.process_tree && finding.process_tree.length > 0 && (
                            <ProcessTree nodes={finding.process_tree} />
                          )}

                          <div className="mt-3 text-[13px] hl-text-muted">
                            处置建议：{finding.remediation}
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </article>
            )
          })}
        </section>
      )}

      {/* 敏感处置二次确认弹窗（Astryx AlertDialog） */}
      <AlertDialog
        isOpen={pendingAction !== null}
        onOpenChange={(open) => {
          if (!open && !isConfirmBusy) setPendingAction(null)
        }}
        title={`确认执行安全处置：${pendingAction?.action.label ?? ''}`}
        description={
          pendingAction
            ? `关联告警：${pendingAction.findingTitle}\n处置目标：${pendingAction.action.target}（动作类型：${pendingAction.action.type}）\n执行说明：${
                ACTION_CONSEQUENCE[pendingAction.action.type] ||
                '将在目标主机上通过白名单安全处置引擎直接执行修复并写入审计日志。'
              }`
            : ''
        }
        cancelLabel="取消"
        actionLabel={isConfirmBusy ? '执行中...' : '确认执行'}
        actionVariant={pendingAction?.severity === 'low' ? 'primary' : 'destructive'}
        isActionLoading={isConfirmBusy}
        onAction={() => void confirmAndExecute()}
      />
    </div>
  )
}
