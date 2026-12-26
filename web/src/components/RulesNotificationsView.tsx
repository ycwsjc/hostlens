import { useMemo, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import {
  AlertDialog,
  Button,
  Divider,
  EmptyState,
  NumberInput,
  SegmentedControl,
  SegmentedControlItem,
  Selector,
  Skeleton,
  StatusDot,
  Switch,
  TextInput,
} from '../astryx'
import {
  BellRing,
  FileCode2,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Send,
  Trash2,
  X,
} from 'lucide-react'
import type {
  RulePattern,
  RuleSetResponse,
  WebhookChannel,
  WebhookTarget,
} from '../types'

interface RulesNotificationsViewProps {
  ruleset: RuleSetResponse | null
  webhooks: WebhookTarget[]
  reloadingRules: boolean
  savingWebhooks: boolean
  testingWebhookId: string | null
  onReloadRules: () => Promise<void>
  onSaveWebhooks: (next: WebhookTarget[]) => Promise<void>
  onTestWebhook: (target: WebhookTarget) => Promise<void>
}

const RULE_CATEGORY_TABS = [
  { id: 'all', label: '全部规则' },
  { id: 'ssh_brute_force', label: 'SSH 爆破' },
  { id: 'reverse_shell', label: '反弹 Shell' },
  { id: 'cron_persistence', label: 'Cron 持久化' },
  { id: 'suspicious_ssh_key', label: 'SSH 公钥' },
  { id: 'malicious_process', label: '异常进程' },
  { id: 'privilege_escalation', label: '提权规则' },
]

const CATEGORY_LABELS: Record<string, string> = {
  ssh_brute_force: 'SSH 爆破',
  reverse_shell: '反弹 Shell',
  cron_persistence: 'Cron 持久化',
  temp_exec_path: '临时目录执行',
  suspicious_ssh_key: '可疑公钥',
  malicious_process: '异常进程',
  privilege_escalation: '提权规则',
  file_integrity: '文件完整性',
}

const SEVERITY_BADGE: Record<string, { label: string; className: string }> = {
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

const CHANNEL_OPTIONS: Array<{
  value: WebhookChannel
  label: string
  placeholder: string
  badgeClass: string
}> = [
  {
    value: 'feishu',
    label: '飞书 (Feishu)',
    placeholder: 'https://open.feishu.cn/open-apis/bot/v2/hook/...',
    badgeClass: 'bg-blue-600/10 text-blue-700 dark:bg-blue-500/20 dark:text-blue-300',
  },
  {
    value: 'dingtalk',
    label: '钉钉 (DingTalk)',
    placeholder: 'https://oapi.dingtalk.com/robot/send?access_token=...',
    badgeClass: 'bg-sky-600/10 text-sky-700 dark:bg-sky-500/20 dark:text-sky-300',
  },
  {
    value: 'wecom',
    label: '企业微信 (WeCom)',
    placeholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...',
    badgeClass: 'bg-emerald-600/10 text-emerald-700 dark:bg-emerald-500/20 dark:text-emerald-300',
  },
  {
    value: 'discord',
    label: 'Discord',
    placeholder: 'https://discord.com/api/webhooks/...',
    badgeClass: 'bg-indigo-600/10 text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300',
  },
  {
    value: 'telegram',
    label: 'Telegram',
    placeholder: 'https://api.telegram.org/bot<TOKEN>/sendMessage',
    badgeClass: 'bg-cyan-600/10 text-cyan-700 dark:bg-cyan-500/20 dark:text-cyan-300',
  },
  {
    value: 'generic',
    label: '通用 Webhook',
    placeholder: 'https://hooks.example.com/security/alerts',
    badgeClass: 'bg-slate-500/12 text-slate-700 dark:bg-slate-400/20 dark:text-slate-300',
  },
]

const CHANNEL_MAP = Object.fromEntries(
  CHANNEL_OPTIONS.map((c) => [c.value, c])
) as Record<WebhookChannel, (typeof CHANNEL_OPTIONS)[number]>

const SEVERITY_OPTIONS = [
  { value: 'critical', label: '仅严重 (critical)' },
  { value: 'high', label: '高危及以上 (high+)' },
  { value: 'medium', label: '中危及以上 (medium+)' },
  { value: 'low', label: '全部级别 (low+)' },
]

function maskWebhookUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl)
    const path = u.pathname
    const shortPath =
      path.length > 26 ? `${path.slice(0, 18)}...${path.slice(-6)}` : path
    return `${u.origin}${shortPath}${u.search ? '?...' : ''}`
  } catch {
    return rawUrl.length > 44 ? `${rawUrl.slice(0, 34)}...${rawUrl.slice(-6)}` : rawUrl
  }
}

function emptyWebhookDraft(): WebhookTarget {
  return {
    id: '',
    name: '',
    channel: 'feishu',
    url: '',
    enabled: true,
    min_severity: 'high',
    cooldown_sec: 300,
    secret: '',
    chat_id: '',
  }
}

export function RulesNotificationsView({
  ruleset,
  webhooks,
  reloadingRules,
  savingWebhooks,
  testingWebhookId,
  onReloadRules,
  onSaveWebhooks,
  onTestWebhook,
}: RulesNotificationsViewProps) {
  const [ruleCat, setRuleCat] = useState<string>('all')
  const [ruleSearch, setRuleSearch] = useState<string>('')
  const [modalOpen, setModalOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [draft, setDraft] = useState<WebhookTarget>(emptyWebhookDraft())
  const [deleteTarget, setDeleteTarget] = useState<WebhookTarget | null>(null)

  const allRules = useMemo<RulePattern[]>(() => {
    return ruleset?.rules ?? []
  }, [ruleset])

  const filteredRules = useMemo(() => {
    const q = ruleSearch.trim().toLowerCase()
    return allRules.filter((r) => {
      if (ruleCat !== 'all' && r.category !== ruleCat) return false
      if (!q) return true
      return (
        r.id.toLowerCase().includes(q) ||
        r.name.toLowerCase().includes(q) ||
        r.pattern.toLowerCase().includes(q) ||
        r.description.toLowerCase().includes(q)
      )
    })
  }, [allRules, ruleCat, ruleSearch])

  const openAddModal = () => {
    setEditingId(null)
    setDraft(emptyWebhookDraft())
    setModalOpen(true)
  }

  const openEditModal = (wh: WebhookTarget) => {
    setEditingId(wh.id)
    setDraft({
      ...wh,
      secret: wh.secret ?? '',
      chat_id: wh.chat_id ?? '',
    })
    setModalOpen(true)
  }

  const handleToggleWebhook = async (wh: WebhookTarget, enabled: boolean) => {
    const next = webhooks.map((item) =>
      item.id === wh.id ? { ...item, enabled } : item
    )
    await onSaveWebhooks(next)
  }

  const handleDeleteWebhook = async () => {
    if (!deleteTarget) return
    const next = webhooks.filter((item) => item.id !== deleteTarget.id)
    await onSaveWebhooks(next)
    setDeleteTarget(null)
  }

  const isDraftValid =
    draft.name.trim().length > 0 &&
    /^https?:\/\/\S+$/i.test(draft.url.trim()) &&
    draft.cooldown_sec >= 0 &&
    draft.cooldown_sec <= 86400

  const handleSubmitDraft = async () => {
    if (!isDraftValid) return
    const cleaned: WebhookTarget = {
      id: editingId || `${draft.channel}-${Date.now().toString(36)}`,
      name: draft.name.trim(),
      channel: draft.channel,
      url: draft.url.trim(),
      enabled: draft.enabled,
      min_severity: draft.min_severity,
      cooldown_sec: draft.cooldown_sec,
      ...(draft.secret?.trim() ? { secret: draft.secret.trim() } : {}),
      ...(draft.channel === 'telegram' && draft.chat_id?.trim()
        ? { chat_id: draft.chat_id.trim() }
        : {}),
    }

    const next = editingId
      ? webhooks.map((item) => (item.id === editingId ? cleaned : item))
      : [...webhooks, cleaned]

    await onSaveWebhooks(next)
    setModalOpen(false)
  }

  const selectedChannelMeta = CHANNEL_MAP[draft.channel] || CHANNEL_OPTIONS[0]

  return (
    <div className="space-y-4">
      {/* 页面主标题 */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight hl-text-primary">规则与通知</h1>
          <p className="mt-0.5 text-sm hl-text-muted">
            管理 YAML 热加载检测规则集与多通道 Webhook 安全告警分发（支持飞书、钉钉、企微、Discord、Telegram 与通用 Webhook）
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2.5">
          <Button
            label={reloadingRules ? '热重载中...' : '热重载 YAML 规则'}
            variant="secondary"
            size="md"
            isLoading={reloadingRules}
            onClick={() => void onReloadRules()}
            icon={<RefreshCw className="h-4 w-4" />}
          />
          <Button
            label="添加告警通道"
            variant="primary"
            size="md"
            onClick={openAddModal}
            icon={<Plus className="h-4 w-4" />}
          />
        </div>
      </div>

      {/* 上半区：YAML 检测规则引擎 */}
      <section className="hl-panel overflow-hidden">
        <div className="space-y-3 border-b px-5 py-3.5 hl-divider">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <FileCode2 className="h-[18px] w-[18px] shrink-0 text-blue-600 dark:text-blue-400" />
                <h2 className="text-base font-semibold hl-text-primary">
                  YAML 检测规则库
                </h2>
                {ruleset && (
                  <span className="rounded bg-blue-600/10 px-2 py-0.5 hl-mono text-xs font-medium text-blue-700 dark:bg-blue-500/20 dark:text-blue-300">
                    v{ruleset.version} · {ruleset.enabled_rules}/{ruleset.total_rules} 条已启用
                  </span>
                )}
              </div>
              <p className="mt-0.5 text-[13px] hl-text-muted">
                规则源：<span className="hl-mono">{ruleset?.source_path || ruleset?.rules_path || 'rules/builtin_rules.yaml'}</span>
                {ruleset?.loaded_at
                  ? ` · 最近加载 ${ruleset.loaded_at.replace('T', ' ').slice(0, 19)}`
                  : ''}
              </p>
            </div>

            <div className="w-64">
              <TextInput
                type="search"
                label="检索规则"
                isLabelHidden
                size="md"
                placeholder="按规则 ID、名称或正则检索..."
                startIcon={<Search className="h-4 w-4" />}
                value={ruleSearch}
                onChange={(val) => setRuleSearch(val)}
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <SegmentedControl
              label="筛选 YAML 规则分类"
              size="md"
              value={ruleCat}
              onChange={setRuleCat}
            >
              {RULE_CATEGORY_TABS.map((t) => (
                <SegmentedControlItem key={t.id} value={t.id} label={t.label} />
              ))}
            </SegmentedControl>
          </div>
        </div>

        {!ruleset ? (
          <div className="space-y-3 p-5">
            <Skeleton height={20} width="40%" />
            <Skeleton height={20} width="80%" />
            <Skeleton height={20} width="65%" />
          </div>
        ) : filteredRules.length === 0 ? (
          <div className="p-8">
            <EmptyState
              isCompact
              title="暂无匹配的检测规则"
              description="请尝试切换规则分类或清空搜索关键词"
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b text-[13px] hl-divider hl-text-muted">
                  <th className="py-2.5 pl-5 pr-3 font-medium">规则 ID</th>
                  <th className="py-2.5 pr-3 font-medium">规则名称与说明</th>
                  <th className="py-2.5 pr-3 font-medium">分类</th>
                  <th className="py-2.5 pr-3 font-medium">级别</th>
                  <th className="py-2.5 pr-4 font-medium">匹配正则 (Rust Regex)</th>
                  <th className="py-2.5 pr-5 text-right font-medium">状态</th>
                </tr>
              </thead>
              <tbody className="divide-y hl-divider">
                {filteredRules.map((rule) => {
                  const sev = SEVERITY_BADGE[rule.severity] || SEVERITY_BADGE.low
                  return (
                    <tr key={rule.id} className="hl-row-hover">
                      <td className="whitespace-nowrap py-2.5 pl-5 pr-3 hl-mono text-[13px] font-medium hl-text-primary">
                        {rule.id}
                      </td>
                      <td className="max-w-[300px] py-2.5 pr-3">
                        <div className="font-medium hl-text-primary">{rule.name}</div>
                        <div className="mt-0.5 text-[13px] leading-snug hl-text-muted">
                          {rule.description}
                        </div>
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3 text-[13px] hl-text-secondary">
                        {CATEGORY_LABELS[rule.category] || rule.category}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-3">
                        <span
                          className={`rounded px-2 py-0.5 text-xs font-semibold ${sev.className}`}
                        >
                          {sev.label}
                        </span>
                      </td>
                      <td
                        className="max-w-[300px] truncate py-2.5 pr-4 hl-mono text-[13px] hl-text-secondary"
                        title={rule.pattern}
                      >
                        {rule.pattern}
                      </td>
                      <td className="whitespace-nowrap py-2.5 pr-5 text-right">
                        <span
                          className={`inline-flex items-center gap-1.5 text-[13px] font-medium ${
                            rule.enabled
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'hl-text-muted'
                          }`}
                        >
                          <StatusDot
                            variant={rule.enabled ? 'success' : 'warning'}
                            label={rule.enabled ? '已启用' : '已停用'}
                          />
                          <span>{rule.enabled ? '已启用' : '已停用'}</span>
                        </span>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* 底部基线白名单/默认 FIM 摘要 */}
        {ruleset && (
          <div className="grid grid-cols-1 gap-4 border-t px-5 py-3 text-[13px] hl-divider md:grid-cols-3">
            <div>
              <span className="font-medium hl-text-secondary">高危临时目录：</span>
              <span className="hl-mono hl-text-muted">
                {ruleset.high_risk_temp_dirs.join(' · ') || '--'}
              </span>
            </div>
            <div className="md:col-span-2">
              <span className="font-medium hl-text-secondary">默认 FIM 监控基线：</span>
              <span className="hl-mono hl-text-muted">
                {ruleset.default_fim_paths.join(' · ') || '--'}
              </span>
            </div>
          </div>
        )}
      </section>

      {/* 下半区：Webhook 多通道告警配置 */}
      <section className="hl-panel overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b px-5 py-3.5 hl-divider">
          <div>
            <div className="flex items-center gap-2">
              <BellRing className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
              <h2 className="text-base font-semibold hl-text-primary">Webhook 多通道告警通知</h2>
              <span className="text-[13px] tabular-nums hl-text-muted">
                共 {webhooks.length} 个通道（已启用 {webhooks.filter((w) => w.enabled).length}）
              </span>
            </div>
            <p className="mt-0.5 text-[13px] hl-text-muted">
              当 HIDS 检出高危威胁或 inotify 捕获文件篡改时自动按级别过滤与冷却防风暴推送
            </p>
          </div>

          <Button
            label="新增通道"
            variant="secondary"
            size="md"
            onClick={openAddModal}
            icon={<Plus className="h-4 w-4" />}
          />
        </div>

        {webhooks.length === 0 ? (
          <div className="p-8">
            <EmptyState
              isCompact
              title="尚未配置 Webhook 告警通道"
              description="支持飞书、钉钉、企业微信、Discord、Telegram 与通用 JSON Webhook，点击添加即可在线启用与测试推送"
              actions={
                <Button
                  label="立即添加告警通道"
                  variant="primary"
                  size="md"
                  onClick={openAddModal}
                  icon={<Plus className="h-4 w-4" />}
                />
              }
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b text-[13px] hl-divider hl-text-muted">
                  <th className="py-2.5 pl-5 pr-3 font-medium">通道名称</th>
                  <th className="py-2.5 pr-3 font-medium">平台类型</th>
                  <th className="py-2.5 pr-3 font-medium">Webhook 地址</th>
                  <th className="py-2.5 pr-3 font-medium">触发级别</th>
                  <th className="py-2.5 pr-3 text-right font-medium">静默冷却</th>
                  <th className="py-2.5 pr-3 font-medium">启用状态</th>
                  <th className="py-2.5 pr-5 text-right font-medium">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y hl-divider">
                {webhooks.map((wh) => {
                  const chMeta = CHANNEL_MAP[wh.channel] || CHANNEL_OPTIONS[5]
                  const sev = SEVERITY_BADGE[wh.min_severity] || SEVERITY_BADGE.high
                  const isTesting = testingWebhookId === wh.id

                  return (
                    <tr key={wh.id} className="hl-row-hover">
                      <td className="whitespace-nowrap py-3 pl-5 pr-3 font-medium hl-text-primary">
                        {wh.name}
                      </td>
                      <td className="whitespace-nowrap py-3 pr-3">
                        <span
                          className={`rounded px-2 py-0.5 text-xs font-semibold ${chMeta.badgeClass}`}
                        >
                          {chMeta.label}
                        </span>
                      </td>
                      <td
                        className="max-w-[260px] truncate py-3 pr-3 hl-mono text-[13px] hl-text-muted"
                        title={wh.url}
                      >
                        {maskWebhookUrl(wh.url)}
                      </td>
                      <td className="whitespace-nowrap py-3 pr-3">
                        <span
                          className={`rounded px-2 py-0.5 text-xs font-semibold ${sev.className}`}
                        >
                          {sev.label}+
                        </span>
                      </td>
                      <td className="whitespace-nowrap py-3 pr-3 text-right hl-mono text-[13px] tabular-nums hl-text-secondary">
                        {wh.cooldown_sec}s
                      </td>
                      <td className="whitespace-nowrap py-3 pr-3">
                        <Switch
                          label={`启用 ${wh.name}`}
                          isLabelHidden
                          size="sm"
                          value={wh.enabled}
                          isDisabled={savingWebhooks}
                          onChange={(checked) => void handleToggleWebhook(wh, checked)}
                        />
                      </td>
                      <td className="whitespace-nowrap py-3 pr-5 text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <Button
                            label={isTesting ? '发送中...' : '测试发送'}
                            variant="secondary"
                            size="sm"
                            isLoading={isTesting}
                            isDisabled={testingWebhookId !== null && !isTesting}
                            onClick={() => void onTestWebhook(wh)}
                            icon={<Send className="h-3.5 w-3.5" />}
                          />
                          <button
                            type="button"
                            aria-label={`编辑 ${wh.name}`}
                            onClick={() => openEditModal(wh)}
                            className="inline-flex h-8 w-8 items-center justify-center rounded-md hl-text-secondary hl-row-hover"
                          >
                            <Pencil className="h-4 w-4" />
                          </button>
                          <button
                            type="button"
                            aria-label={`删除 ${wh.name}`}
                            onClick={() => setDeleteTarget(wh)}
                            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-red-600 hover:bg-red-500/10 dark:text-red-400"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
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

      {/* 新增/编辑 Webhook 弹窗 */}
      <AnimatePresence>
        {modalOpen && (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center p-4"
            role="dialog"
            aria-modal="true"
            aria-label={editingId ? '编辑告警通道' : '添加告警通道'}
          >
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => {
                if (!savingWebhooks) setModalOpen(false)
              }}
              className="absolute inset-0 bg-slate-950/40 backdrop-blur-xs"
            />
            <motion.div
              initial={{ opacity: 0, scale: 0.98, y: 6 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.98, y: 6 }}
              transition={{ duration: 0.16, ease: 'easeOut' }}
              className="relative z-10 w-full max-w-lg rounded-xl border p-6 hl-overlay-panel"
            >
              <div className="flex items-center justify-between pb-4">
                <div className="flex items-center gap-2 text-lg font-semibold hl-text-primary">
                  <BellRing className="h-5 w-5 text-blue-600 dark:text-blue-400" />
                  <span>{editingId ? '编辑告警通道' : '添加 Webhook 告警通道'}</span>
                </div>
                <button
                  type="button"
                  aria-label="关闭告警通道弹窗"
                  onClick={() => setModalOpen(false)}
                  className="inline-flex h-9 w-9 items-center justify-center rounded-lg hl-text-secondary hl-row-hover"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>

              <Divider />

              <div className="mt-4 space-y-4 text-sm">
                <TextInput
                  label="通道名称"
                  isRequired
                  size="md"
                  placeholder="例如：安全值班飞书群"
                  value={draft.name}
                  onChange={(val) => setDraft({ ...draft, name: val })}
                />

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Selector
                    label="通知平台"
                    size="md"
                    options={CHANNEL_OPTIONS.map((c) => ({ value: c.value, label: c.label }))}
                    value={draft.channel}
                    onChange={(val) =>
                      setDraft({ ...draft, channel: val as WebhookChannel })
                    }
                  />

                  <Selector
                    label="最低触发级别"
                    size="md"
                    options={SEVERITY_OPTIONS}
                    value={draft.min_severity}
                    onChange={(val) =>
                      setDraft({
                        ...draft,
                        min_severity: val as WebhookTarget['min_severity'],
                      })
                    }
                  />
                </div>

                <TextInput
                  label="Webhook URL"
                  isRequired
                  size="md"
                  placeholder={selectedChannelMeta.placeholder}
                  value={draft.url}
                  status={
                    draft.url.trim().length > 0 && !/^https?:\/\/\S+$/i.test(draft.url.trim())
                      ? { type: 'error', message: '请输入合法的 http:// 或 https:// Webhook 地址' }
                      : undefined
                  }
                  onChange={(val) => setDraft({ ...draft, url: val })}
                />

                {draft.channel === 'telegram' && (
                  <TextInput
                    label="Telegram Chat ID"
                    description="目标群组或频道的数字 ID（例如 -1001234567890）"
                    size="md"
                    placeholder="-1001234567890"
                    value={draft.chat_id ?? ''}
                    onChange={(val) => setDraft({ ...draft, chat_id: val })}
                  />
                )}

                <div className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
                  <NumberInput
                    label="防风暴冷却时间"
                    size="md"
                    units="秒"
                    isIntegerOnly
                    hasNumberSteppers
                    min={0}
                    max={86400}
                    value={draft.cooldown_sec}
                    onChange={(val) => setDraft({ ...draft, cooldown_sec: val })}
                  />

                  <TextInput
                    label="签名密钥 (可选)"
                    size="md"
                    placeholder="留空则不附加签名"
                    value={draft.secret ?? ''}
                    onChange={(val) => setDraft({ ...draft, secret: val })}
                  />
                </div>

                <Switch
                  label="保存后立即启用此告警通道"
                  value={draft.enabled}
                  onChange={(checked) => setDraft({ ...draft, enabled: checked })}
                />
              </div>

              <div className="mt-6 flex justify-end gap-2.5">
                <Button
                  label="取消"
                  variant="secondary"
                  size="md"
                  isDisabled={savingWebhooks}
                  onClick={() => setModalOpen(false)}
                />
                <Button
                  label={savingWebhooks ? '保存中...' : '保存通道'}
                  variant="primary"
                  size="md"
                  isLoading={savingWebhooks}
                  isDisabled={!isDraftValid}
                  onClick={() => void handleSubmitDraft()}
                />
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      {/* 删除通道二次确认 */}
      <AlertDialog
        isOpen={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open && !savingWebhooks) setDeleteTarget(null)
        }}
        title={`确认删除告警通道：${deleteTarget?.name ?? ''}`}
        description="删除后该通道将不再接收安全告警推送，是否确认继续？"
        cancelLabel="取消"
        actionLabel={savingWebhooks ? '删除中...' : '确认删除'}
        actionVariant="destructive"
        isActionLoading={savingWebhooks}
        onAction={() => void handleDeleteWebhook()}
      />
    </div>
  )
}
