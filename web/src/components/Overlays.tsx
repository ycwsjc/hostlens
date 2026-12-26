import { useEffect, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import {
  Banner,
  Button,
  CodeBlock,
  Divider,
  NumberInput,
  TextInput,
} from '../astryx'
import {
  Activity,
  Cpu,
  FlaskConical,
  KeyRound,
  RotateCcw,
  ShieldAlert,
  SlidersHorizontal,
  X,
} from 'lucide-react'
import type { EngineInspectPayload, ThresholdConfig } from '../types'

interface EngineInspectorDrawerProps {
  payload: EngineInspectPayload | null
  onClose: () => void
  onCopy?: (msg: string) => void
}

export function EngineInspectorDrawer({
  payload,
  onClose,
  onCopy,
}: EngineInspectorDrawerProps) {
  useEffect(() => {
    if (!payload) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [payload, onClose])

  return (
    <AnimatePresence>
      {payload && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label="Rust 引擎采集详情"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="absolute inset-0 bg-slate-950/35 backdrop-blur-xs"
          />
          <motion.aside
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ duration: 0.2, ease: 'easeOut' }}
            className="relative z-10 flex h-full w-full max-w-2xl flex-col border-l p-6 hl-overlay-panel"
          >
            <div className="flex items-start justify-between gap-4 pb-4">
              <div>
                <div className="flex items-center gap-2 text-lg font-semibold hl-text-primary">
                  <Cpu className="h-5 w-5 text-blue-600 dark:text-blue-400" />
                  <span>引擎采集详情 · {payload.title}</span>
                </div>
                <p className="mt-1 text-sm hl-text-muted">
                  展示 Rust 原生零子进程 /proc 与 HIDS 检测引擎的执行耗时、版本信息与原始 JSON 报文
                </p>
              </div>
              <button
                type="button"
                aria-label="关闭引擎详情抽屉"
                onClick={onClose}
                className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg hl-text-secondary hl-row-hover"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <Divider />

            <div className="mt-4 space-y-4 overflow-y-auto pr-1 text-sm">
              <dl className="hl-inset grid grid-cols-1 gap-x-6 gap-y-2.5 p-4 sm:grid-cols-2">
                <div className="flex items-baseline gap-2.5">
                  <dt className="w-20 shrink-0 text-[13px] font-medium hl-text-muted">引擎耗时</dt>
                  <dd className="hl-mono text-sm font-semibold tabular-nums text-blue-700 dark:text-blue-400">
                    {payload.duration_ms} ms
                  </dd>
                </div>
                <div className="flex items-baseline gap-2.5">
                  <dt className="w-20 shrink-0 text-[13px] font-medium hl-text-muted">采样时间</dt>
                  <dd className="hl-mono text-[13px] tabular-nums hl-text-primary">
                    {payload.timestamp}
                  </dd>
                </div>
                <div className="flex items-baseline gap-2.5">
                  <dt className="w-20 shrink-0 text-[13px] font-medium hl-text-muted">采集引擎</dt>
                  <dd className="hl-mono text-[13px] hl-text-primary">
                    {payload.engine}
                    {payload.version ? ` v${payload.version}` : ''}
                  </dd>
                </div>
                {payload.rss_label && (
                  <div className="flex items-baseline gap-2.5">
                    <dt className="w-20 shrink-0 text-[13px] font-medium hl-text-muted">自身内存</dt>
                    <dd className="hl-mono text-[13px] tabular-nums hl-text-primary">
                      {payload.rss_label} RSS
                    </dd>
                  </div>
                )}
                <div className="flex items-baseline gap-2.5 sm:col-span-2">
                  <dt className="w-20 shrink-0 text-[13px] font-medium hl-text-muted">采集源</dt>
                  <dd className="min-w-0 flex-1 break-all hl-mono text-[13px] hl-text-primary">
                    {payload.source}
                  </dd>
                </div>
              </dl>

              <CodeBlock
                code={JSON.stringify(payload.raw, null, 2)}
                language="json"
                title="原始 JSON 报文"
                size="md"
                hasCopyButton
                hasLineNumbers
                maxHeight={500}
                onCopy={() => onCopy?.('JSON 报文已复制到剪贴板')}
              />
            </div>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  )
}

interface DemoLabDrawerProps {
  open: boolean
  onClose: () => void
  onStress: () => Promise<void>
  onSimulate: () => Promise<void>
  onCleanup: () => Promise<void>
  busyAction: string | null
  lastMessage: string | null
}

export function DemoLabDrawer({
  open,
  onClose,
  onStress,
  onSimulate,
  onCleanup,
  busyAction,
  lastMessage,
}: DemoLabDrawerProps) {
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          role="dialog"
          aria-modal="true"
          aria-label="安全测试控制台"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="absolute inset-0 bg-slate-950/35 backdrop-blur-xs"
          />
          <motion.aside
            initial={{ x: '100%' }}
            animate={{ x: 0 }}
            exit={{ x: '100%' }}
            transition={{ duration: 0.2, ease: 'easeOut' }}
            className="relative z-10 flex h-full w-full max-w-md flex-col border-l p-6 hl-overlay-panel"
          >
            <div className="flex items-start justify-between gap-4 pb-4">
              <div>
                <div className="flex items-center gap-2 text-lg font-semibold hl-text-primary">
                  <FlaskConical className="h-5 w-5 text-blue-600 dark:text-blue-400" />
                  <span>安全测试控制台</span>
                </div>
                <p className="mt-1 text-sm hl-text-muted">
                  快捷键 <span className="hl-mono">Ctrl+Shift+D</span> · 沙箱隔离演练负载波动与 6 类攻击检测
                </p>
              </div>
              <button
                type="button"
                aria-label="关闭演练控制台"
                onClick={onClose}
                className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg hl-text-secondary hl-row-hover"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <Divider />

            <div className="mt-4 space-y-4 overflow-y-auto pr-1 text-sm">
              <Banner
                status="info"
                container="card"
                title="沙箱隔离说明"
                description="所有模拟仅作用于独立沙箱目录与 RFC 5737 保留测试地址段（198.51.100.88），不影响宿主机既有业务服务与正常系统账号。"
              />

              <div className="divide-y rounded-xl border hl-border hl-divider">
                <div className="p-4">
                  <div className="flex items-center gap-2 text-[15px] font-semibold hl-text-primary">
                    <Activity className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
                    <span>1. 触发 8 秒性能压测</span>
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed hl-text-secondary">
                    在目标节点后台执行 8 秒受控计算负载，用于观察系统概览 CPU 峰值曲线与动态阈值预警响应。
                  </p>
                  <div className="mt-3">
                    <Button
                      label={busyAction === 'stress' ? '压测启动中...' : '启动 8 秒性能压测'}
                      variant="secondary"
                      size="md"
                      isLoading={busyAction === 'stress'}
                      isDisabled={busyAction !== null && busyAction !== 'stress'}
                      onClick={() => void onStress()}
                    />
                  </div>
                </div>

                <div className="p-4">
                  <div className="flex items-center gap-2 text-[15px] font-semibold text-red-700 dark:text-red-400">
                    <ShieldAlert className="h-[18px] w-[18px]" />
                    <span>2. 触发 6 类安全模拟测试</span>
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed hl-text-secondary">
                    触发 SSH 爆破日志（198.51.100.88）、隔离后门账号与公钥、4 层进程调用链反弹 Shell、沙箱 SUID/sudoers、已删文件驻留进程与沙箱配置篡改（同步触发 inotify 毫秒报警）。
                  </p>
                  <div className="mt-3">
                    <Button
                      label={busyAction === 'simulate' ? '正在执行模拟...' : '执行 6 类安全模拟'}
                      variant="destructive"
                      size="md"
                      isLoading={busyAction === 'simulate'}
                      isDisabled={busyAction !== null && busyAction !== 'simulate'}
                      onClick={() => void onSimulate()}
                    />
                  </div>
                </div>

                <div className="p-4">
                  <div className="flex items-center gap-2 text-[15px] font-semibold text-emerald-700 dark:text-emerald-400">
                    <RotateCcw className="h-[18px] w-[18px]" />
                    <span>3. 清理测试环境并恢复基线</span>
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed hl-text-secondary">
                    终止测试进程、删除演练账号与临时防火墙规则，从 SHA-256 备份恢复沙箱配置并重新执行全量安全检查。
                  </p>
                  <div className="mt-3">
                    <Button
                      label={busyAction === 'cleanup' ? '正在清理还原...' : '清理并恢复基线'}
                      variant="secondary"
                      size="md"
                      isLoading={busyAction === 'cleanup'}
                      isDisabled={busyAction !== null && busyAction !== 'cleanup'}
                      onClick={() => void onCleanup()}
                    />
                  </div>
                </div>
              </div>

              {lastMessage && (
                <Banner
                  status="success"
                  container="card"
                  title="最近执行结果"
                  description={lastMessage}
                />
              )}
            </div>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  )
}

interface ThresholdModalProps {
  open: boolean
  config: ThresholdConfig | null
  onClose: () => void
  onSave: (cfg: ThresholdConfig) => Promise<void>
}

export function ThresholdModal({ open, config, onClose, onSave }: ThresholdModalProps) {
  const [form, setForm] = useState<ThresholdConfig | null>(config)
  const [saving, setSaving] = useState(false)

  useEffect(() => {
    setForm(config)
  }, [config, open])

  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !saving) onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, saving, onClose])

  const cpuInvalid = form ? form.cpu_warn >= form.cpu_crit : false
  const memInvalid = form ? form.mem_warn >= form.mem_crit : false
  const diskInvalid = form ? form.disk_warn >= form.disk_crit : false
  const sshInvalid = form ? form.ssh_fail_threshold < 2 || form.ssh_fail_threshold > 50 : false
  const hasValidationError = cpuInvalid || memInvalid || diskInvalid || sshInvalid

  const handleSave = async () => {
    if (!form || hasValidationError) return
    setSaving(true)
    try {
      await onSave(form)
      onClose()
    } finally {
      setSaving(false)
    }
  }

  return (
    <AnimatePresence>
      {open && form && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="阈值策略配置"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={() => {
              if (!saving) onClose()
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
                <SlidersHorizontal className="h-5 w-5 text-blue-600 dark:text-blue-400" />
                <span>阈值策略配置</span>
              </div>
              <button
                type="button"
                aria-label="关闭阈值弹窗"
                onClick={onClose}
                className="inline-flex h-9 w-9 items-center justify-center rounded-lg hl-text-secondary hl-row-hover"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <Divider />

            <div className="mt-4 space-y-4 text-sm">
              {(
                [
                  ['CPU 使用率', 'cpu_warn', 'cpu_crit', cpuInvalid],
                  ['内存使用率', 'mem_warn', 'mem_crit', memInvalid],
                  ['根分区占用', 'disk_warn', 'disk_crit', diskInvalid],
                ] as const
              ).map(([label, warnKey, critKey, invalid]) => (
                <div key={warnKey} className="grid grid-cols-1 items-start gap-3 sm:grid-cols-2">
                  <NumberInput
                    label={`${label}预警阈值`}
                    size="md"
                    units="%"
                    isIntegerOnly
                    hasNumberSteppers
                    min={10}
                    max={95}
                    value={form[warnKey]}
                    status={invalid ? { type: 'error', message: '预警线必须小于严重线' } : undefined}
                    onChange={(val) => setForm({ ...form, [warnKey]: val })}
                  />
                  <NumberInput
                    label={`${label}严重阈值`}
                    size="md"
                    units="%"
                    isIntegerOnly
                    hasNumberSteppers
                    min={15}
                    max={99}
                    value={form[critKey]}
                    status={invalid ? { type: 'error', message: '严重线必须大于预警线' } : undefined}
                    onChange={(val) => setForm({ ...form, [critKey]: val })}
                  />
                </div>
              ))}

              <Divider />

              <NumberInput
                label="SSH 暴力破解失败次数阈值"
                description="单个来源 IP 累计认证失败达到该次数时触发异常登录告警"
                size="md"
                units="次"
                isIntegerOnly
                hasNumberSteppers
                min={2}
                max={50}
                value={form.ssh_fail_threshold}
                status={sshInvalid ? { type: 'error', message: '请输入 2 到 50 之间的整数' } : undefined}
                onChange={(val) => setForm({ ...form, ssh_fail_threshold: val })}
              />
            </div>

            <div className="mt-6 flex justify-end gap-2.5">
              <Button
                label="取消"
                variant="secondary"
                size="md"
                isDisabled={saving}
                onClick={onClose}
              />
              <Button
                label={saving ? '保存中...' : '保存并立即生效'}
                variant="primary"
                size="md"
                isLoading={saving}
                isDisabled={hasValidationError}
                onClick={() => void handleSave()}
              />
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  )
}

interface ApiTokenModalProps {
  open: boolean
  authRequired: boolean
  currentToken: string
  onClose: () => void
  onSave: (token: string) => void
}

export function ApiTokenModal({
  open,
  authRequired,
  currentToken,
  onClose,
  onSave,
}: ApiTokenModalProps) {
  const [value, setValue] = useState(currentToken)

  useEffect(() => {
    setValue(currentToken)
  }, [currentToken, open])

  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])

  return (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="API Token 凭证设置"
        >
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            onClick={onClose}
            className="absolute inset-0 bg-slate-950/40 backdrop-blur-xs"
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.98, y: 6 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.98, y: 6 }}
            transition={{ duration: 0.16, ease: 'easeOut' }}
            className="relative z-10 w-full max-w-md rounded-xl border p-6 hl-overlay-panel"
          >
            <div className="flex items-center justify-between pb-4">
              <div className="flex items-center gap-2 text-lg font-semibold hl-text-primary">
                <KeyRound className="h-5 w-5 text-blue-600 dark:text-blue-400" />
                <span>API Token 凭证</span>
              </div>
              <button
                type="button"
                aria-label="关闭凭证弹窗"
                onClick={onClose}
                className="inline-flex h-9 w-9 items-center justify-center rounded-lg hl-text-secondary hl-row-hover"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <Divider />

            <div className="mt-4 space-y-4 text-sm">
              {authRequired && (
                <Banner
                  status="warning"
                  container="card"
                  title="服务端已启用 API 鉴权"
                  description="请输入 config.yaml 中配置的 api_token。凭证仅缓存在当前浏览器标签页的 sessionStorage 中，关闭标签页后自动清除。"
                />
              )}

              <TextInput
                type="password"
                label="API 访问令牌 (X-API-Token)"
                description="保存后将自动附加到所有 API 请求头并重连 SSE 实时事件流"
                size="md"
                placeholder="输入服务端 API Token（留空可清除）"
                value={value}
                onChange={(val) => setValue(val)}
              />
            </div>

            <div className="mt-6 flex items-center justify-between gap-2.5">
              {currentToken ? (
                <Button
                  label="清除凭证"
                  variant="secondary"
                  size="md"
                  onClick={() => {
                    onSave('')
                    onClose()
                  }}
                />
              ) : (
                <span />
              )}
              <div className="flex items-center gap-2.5">
                <Button label="取消" variant="secondary" size="md" onClick={onClose} />
                <Button
                  label="保存并重连"
                  variant="primary"
                  size="md"
                  onClick={() => {
                    onSave(value.trim())
                    onClose()
                  }}
                />
              </div>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  )
}
