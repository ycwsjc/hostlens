import { useEffect, useMemo, useState } from 'react'
import {
  Button,
  CodeBlock,
  EmptyState,
  SegmentedControl,
  SegmentedControlItem,
  StatusDot,
  TextInput,
} from '../astryx'
import {
  ChevronLeft,
  ChevronRight,
  Download,
  FileText,
  History,
  RefreshCw,
  Search,
} from 'lucide-react'
import { api } from '../api/client'
import type { AuditLog } from '../types'

interface AuditViewProps {
  logs: AuditLog[]
  selectedNodeId: string
  category: string
  onCategoryChange: (cat: string) => void
  onRefresh: () => void
  onNotify: (message: string, type?: 'info' | 'error') => void
}

const PAGE_SIZE = 10

const CATEGORIES = [
  { id: 'all', label: '全部记录' },
  { id: 'alert', label: '安全告警' },
  { id: 'remediation', label: '安全处置' },
  { id: 'scan', label: '安全检查' },
  { id: 'config', label: '规则与配置' },
  { id: 'webhook', label: '告警通知' },
  { id: 'demo', label: '演练记录' },
]

const CATEGORY_LABEL: Record<string, string> = {
  alert: '安全告警',
  fim: '实时文件监控',
  remediation: '安全处置',
  scan: '安全检查',
  config: '规则与配置',
  rules: '规则热重载',
  webhook: '告警通知',
  demo: '演练记录',
  node: '节点上报',
}

const STATUS_META: Record<
  string,
  { label: string; dot: 'success' | 'error' | 'warning'; textClass: string }
> = {
  ok: {
    label: '正常',
    dot: 'success',
    textClass: 'text-emerald-700 dark:text-emerald-400',
  },
  alert: {
    label: '告警',
    dot: 'error',
    textClass: 'text-red-600 dark:text-red-400',
  },
  blocked: {
    label: '已拦截',
    dot: 'warning',
    textClass: 'text-amber-700 dark:text-amber-400',
  },
  failed: {
    label: '失败',
    dot: 'error',
    textClass: 'text-red-600 dark:text-red-400',
  },
  error: {
    label: '失败',
    dot: 'error',
    textClass: 'text-red-600 dark:text-red-400',
  },
}

export function AuditView({
  logs,
  selectedNodeId,
  category,
  onCategoryChange,
  onRefresh,
  onNotify,
}: AuditViewProps) {
  const [previewMd, setPreviewMd] = useState<string | null>(null)
  const [loadingMd, setLoadingMd] = useState(false)
  const [downloadingMd, setDownloadingMd] = useState(false)
  const [keyword, setKeyword] = useState('')
  const [page, setPage] = useState(1)

  useEffect(() => {
    setPreviewMd(null)
  }, [selectedNodeId])

  const handlePreview = async () => {
    if (previewMd) {
      setPreviewMd(null)
      return
    }
    setLoadingMd(true)
    try {
      const res = await api.getReportMarkdown(selectedNodeId)
      setPreviewMd(res.markdown)
    } catch (err) {
      onNotify(`生成巡检报告失败：${err instanceof Error ? err.message : '未知错误'}`, 'error')
    } finally {
      setLoadingMd(false)
    }
  }

  const handleDownload = async () => {
    setDownloadingMd(true)
    try {
      await api.downloadReportMarkdown(selectedNodeId)
      onNotify('Markdown 巡检报告已开始下载', 'info')
    } catch (err) {
      onNotify(`导出巡检报告失败：${err instanceof Error ? err.message : '未知错误'}`, 'error')
    } finally {
      setDownloadingMd(false)
    }
  }

  const filteredLogs = useMemo(() => {
    const q = keyword.trim().toLowerCase()
    if (!q) return logs
    return logs.filter(
      (lg) =>
        lg.message.toLowerCase().includes(q) ||
        lg.command.toLowerCase().includes(q) ||
        lg.action_type.toLowerCase().includes(q) ||
        lg.target.toLowerCase().includes(q) ||
        (lg.node_id && lg.node_id.toLowerCase().includes(q))
    )
  }, [logs, keyword])

  const totalPages = Math.max(1, Math.ceil(filteredLogs.length / PAGE_SIZE))

  useEffect(() => {
    setPage(1)
  }, [category, keyword, selectedNodeId])

  const safePage = Math.min(page, totalPages)
  const startIndex = (safePage - 1) * PAGE_SIZE
  const pagedLogs = filteredLogs.slice(startIndex, startIndex + PAGE_SIZE)
  const showStart = filteredLogs.length === 0 ? 0 : startIndex + 1
  const showEnd = Math.min(filteredLogs.length, startIndex + PAGE_SIZE)

  return (
    <div className="space-y-4">
      {/* 页面主标题 + 报告操作 */}
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight hl-text-primary">审计与报告</h1>
          <p className="mt-0.5 text-sm hl-text-muted">
            汇总当前节点（<span className="hl-mono">{selectedNodeId}</span>）性能指标、6 项基线安全状态与操作审计台账，支持在线预览与 Markdown 巡检报告导出
          </p>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2.5">
          <Button
            label={loadingMd ? '生成中...' : previewMd ? '收起预览' : '在线预览报告'}
            variant="secondary"
            size="md"
            isLoading={loadingMd}
            onClick={() => void handlePreview()}
            icon={<FileText className="h-4 w-4" />}
          />
          <Button
            label={downloadingMd ? '导出中...' : '导出巡检报告 (.md)'}
            variant="primary"
            size="md"
            isLoading={downloadingMd}
            onClick={() => void handleDownload()}
            icon={<Download className="h-4 w-4" />}
          />
        </div>
      </div>

      {/* Markdown 巡检报告预览区 */}
      {previewMd && (
        <section className="hl-panel p-4">
          <CodeBlock
            code={previewMd}
            language="markdown"
            title={`节点 ${selectedNodeId} 性能与安全巡检报告（Markdown 预览）`}
            hasCopyButton
            hasLineNumbers
            maxHeight={230}
            size="md"
            onCopy={() => onNotify('巡检报告内容已复制到剪贴板', 'info')}
          />
        </section>
      )}

      {/* 审计日志表格面板（每页严格 10 条分页） */}
      <section className="hl-panel overflow-hidden">
        <div className="space-y-3 border-b px-5 py-3.5 hl-divider">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <History className="h-[18px] w-[18px] text-blue-600 dark:text-blue-400" />
              <h2 className="text-base font-semibold hl-text-primary">安全事件与操作审计记录</h2>
              <span className="text-[13px] tabular-nums hl-text-muted">
                共 {filteredLogs.length} 条
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className="w-64">
                <TextInput
                  type="search"
                  label="检索审计日志"
                  isLabelHidden
                  size="md"
                  placeholder="按事件、目标或动作检索..."
                  startIcon={<Search className="h-4 w-4" />}
                  value={keyword}
                  onChange={(val) => setKeyword(val)}
                />
              </div>
              <Button
                label="刷新记录"
                variant="secondary"
                size="md"
                onClick={onRefresh}
                icon={<RefreshCw className="h-4 w-4" />}
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <SegmentedControl
              label="筛选审计日志类别"
              size="md"
              value={category}
              onChange={onCategoryChange}
            >
              {CATEGORIES.map((c) => (
                <SegmentedControlItem key={c.id} value={c.id} label={c.label} />
              ))}
            </SegmentedControl>
          </div>
        </div>

        {pagedLogs.length === 0 ? (
          <div className="p-10">
            <EmptyState
              isCompact
              title="暂无匹配的审计日志"
              description={
                keyword.trim()
                  ? '没有符合当前关键词的记录，可清空搜索条件重试'
                  : '当前分类下尚未产生操作或告警日志'
              }
              actions={
                keyword.trim() ? (
                  <Button
                    label="清空搜索"
                    variant="secondary"
                    size="md"
                    onClick={() => setKeyword('')}
                  />
                ) : undefined
              }
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b text-[13px] hl-divider hl-text-muted">
                    <th className="py-2.5 pl-5 pr-4 font-medium">时间</th>
                    <th className="py-2.5 pr-4 font-medium">类别</th>
                    <th className="py-2.5 pr-4 font-medium">状态</th>
                    <th className="py-2.5 pr-4 font-medium">事件说明</th>
                    <th className="py-2.5 pr-5 font-medium">动作 / 详情</th>
                  </tr>
                </thead>
                <tbody className="divide-y hl-divider">
                  {pagedLogs.map((lg) => {
                    const statusMeta = STATUS_META[lg.status] || {
                      label: lg.status,
                      dot: 'warning' as const,
                      textClass: 'hl-text-secondary',
                    }

                    return (
                      <tr key={lg.id} className="hl-row-hover">
                        <td className="whitespace-nowrap py-2.5 pl-5 pr-4 hl-mono text-[13px] tabular-nums hl-text-muted">
                          {lg.created_at.replace('T', ' ').slice(0, 19)}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-4 text-[13px] font-medium hl-text-secondary">
                          {CATEGORY_LABEL[lg.category] || lg.category}
                        </td>
                        <td className="whitespace-nowrap py-2.5 pr-4">
                          <span
                            className={`inline-flex items-center gap-1.5 text-[13px] font-medium ${statusMeta.textClass}`}
                          >
                            <StatusDot variant={statusMeta.dot} label={statusMeta.label} />
                            <span>{statusMeta.label}</span>
                          </span>
                        </td>
                        <td className="py-2.5 pr-4 leading-relaxed hl-text-primary">
                          {lg.message}
                        </td>
                        <td
                          className="max-w-[260px] truncate py-2.5 pr-5 hl-mono text-[13px] hl-text-muted"
                          title={lg.command || lg.action_type}
                        >
                          {lg.command || lg.action_type}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>

            {/* 强制分页底部栏（每页 10 条） */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t px-5 py-3 text-sm hl-divider">
              <span className="text-[13px] tabular-nums hl-text-muted">
                显示第 {showStart}–{showEnd} 条，共 {filteredLogs.length} 条记录（每页 {PAGE_SIZE} 条）
              </span>

              <div className="flex items-center gap-2">
                <Button
                  label="上一页"
                  variant="secondary"
                  size="md"
                  isDisabled={safePage <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  icon={<ChevronLeft className="h-4 w-4" />}
                />
                <span className="px-2 text-[13px] font-medium tabular-nums hl-text-secondary">
                  第 {safePage} / {totalPages} 页
                </span>
                <Button
                  label="下一页"
                  variant="secondary"
                  size="md"
                  isDisabled={safePage >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  icon={<ChevronRight className="h-4 w-4" />}
                />
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  )
}
