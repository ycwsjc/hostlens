import { useEffect, useRef, useState } from 'react'
import { StatusDot } from '../astryx'
import { Check, ChevronDown, Server } from 'lucide-react'
import type { HealthInfo, NodeSummary } from '../types'

interface NodeSwitcherProps {
  nodes: NodeSummary[]
  selectedNodeId: string
  onSelect: (nodeId: string) => void
  health: HealthInfo | null
  fallbackHost?: { hostname: string; ip: string; os: string }
}

function formatRssLabel(rssMb?: number, rssKb?: number): string | null {
  if (typeof rssMb === 'number' && rssMb > 0) {
    return `${rssMb.toFixed(1)} MB RSS`
  }
  if (typeof rssKb === 'number' && rssKb > 0) {
    return `${(rssKb / 1024).toFixed(1)} MB RSS`
  }
  return null
}

function nodeStatusVariant(status: string): 'success' | 'warning' | 'error' {
  const s = status.toLowerCase()
  if (s === 'online' || s === 'active' || s === 'ok') return 'success'
  if (s === 'stale' || s === 'degraded') return 'warning'
  return 'error'
}

export function NodeSwitcher({
  nodes,
  selectedNodeId,
  onSelect,
  health,
  fallbackHost,
}: NodeSwitcherProps) {
  const [open, setOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement | null>(null)

  useEffect(() => {
    if (!open) return
    const handleOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false)
    }
    document.addEventListener('mousedown', handleOutside)
    window.addEventListener('keydown', handleKey)
    return () => {
      document.removeEventListener('mousedown', handleOutside)
      window.removeEventListener('keydown', handleKey)
    }
  }, [open])

  const effectiveNodes: NodeSummary[] =
    nodes.length > 0
      ? nodes
      : [
          {
            node_id: selectedNodeId || 'local',
            hostname: fallbackHost?.hostname || 'local',
            ip: fallbackHost?.ip || '127.0.0.1',
            os: fallbackHost?.os || 'Linux',
            kernel: '',
            arch: 'x86_64',
            agent_version: health?.version || '2.0.0',
            mode: health?.mode || 'hub',
            last_seen: Math.floor(Date.now() / 1000),
            status: 'online',
            score: 100,
            active_threats: 0,
            rss_kb: health?.rss_kb,
            rss_mb: health?.rss_mb,
            fim_watcher_active: health?.fim_watcher_active ?? health?.inotify_active,
          },
        ]

  const current =
    effectiveNodes.find((n) => n.node_id === selectedNodeId) || effectiveNodes[0]

  const currentRss =
    formatRssLabel(current.rss_mb, current.rss_kb) ||
    (current.node_id === (health?.node_id || 'local')
      ? formatRssLabel(health?.rss_mb, health?.rss_kb)
      : null)

  const currentVariant = nodeStatusVariant(current.status)
  const isLocal = current.node_id === 'local' || current.mode === 'hub'

  return (
    <div ref={containerRef} className="relative border-b px-3 py-3 hl-divider">
      <div className="mb-1.5 flex items-center justify-between px-1">
        <span className="text-xs font-medium hl-text-muted">当前纳管节点</span>
        <span className="text-xs tabular-nums hl-text-muted">
          {effectiveNodes.length} 台
        </span>
      </div>

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-haspopup="listbox"
        className="flex w-full items-center justify-between gap-2 rounded-lg border px-2.5 py-2 text-left transition hl-border hl-panel hl-row-hover"
      >
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2">
            <StatusDot
              variant={currentVariant}
              isPulsing={currentVariant === 'success'}
              label={current.status}
            />
            <span className="truncate text-sm font-semibold hl-text-primary">
              {current.hostname || current.node_id}
            </span>
          </div>
          <div className="mt-0.5 flex items-center gap-1.5 truncate text-xs tabular-nums hl-text-muted">
            <span className="truncate">{current.os || 'Linux'}</span>
            <span>·</span>
            <span className="shrink-0">{isLocal ? '本机' : current.node_id}</span>
          </div>
          {currentRss && (
            <div className="mt-1 truncate hl-mono text-xs text-blue-700 dark:text-blue-400">
              Rust Engine · {currentRss}
            </div>
          )}
        </div>
        <ChevronDown
          className={`h-4 w-4 shrink-0 hl-text-muted transition-transform ${
            open ? 'rotate-180' : ''
          }`}
        />
      </button>

      {open && (
        <div
          role="listbox"
          aria-label="切换纳管节点"
          className="absolute left-3 right-3 top-full z-40 mt-1.5 max-h-72 overflow-y-auto rounded-xl border p-1.5 hl-overlay-panel"
        >
          <div className="px-2.5 py-1.5 text-xs font-medium hl-text-muted">
            选择监控主机节点
          </div>
          <div className="space-y-0.5">
            {effectiveNodes.map((node) => {
              const selected = node.node_id === current.node_id
              const variant = nodeStatusVariant(node.status)
              const rss = formatRssLabel(node.rss_mb, node.rss_kb)

              return (
                <button
                  key={node.node_id}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  onClick={() => {
                    onSelect(node.node_id)
                    setOpen(false)
                  }}
                  className={`flex w-full items-start justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition ${
                    selected
                      ? 'bg-blue-600/10 dark:bg-blue-500/15'
                      : 'hl-row-hover'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <StatusDot variant={variant} label={node.status} />
                      <span className="truncate text-sm font-medium hl-text-primary">
                        {node.hostname || node.node_id}
                      </span>
                      {node.active_threats > 0 && (
                        <span className="shrink-0 rounded-full bg-red-600 px-1.5 py-0.5 text-xs font-semibold leading-none text-white tabular-nums">
                          {node.active_threats}
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-x-1.5 text-xs tabular-nums hl-text-muted">
                      <span className="hl-mono">{node.node_id}</span>
                      {node.ip && (
                        <>
                          <span>·</span>
                          <span className="hl-mono">{node.ip}</span>
                        </>
                      )}
                    </div>
                    <div className="mt-0.5 flex items-center gap-1.5 text-xs hl-text-muted">
                      <Server className="h-3.5 w-3.5 shrink-0" />
                      <span className="truncate">
                        {node.os || 'Linux'}
                        {rss ? ` · ${rss}` : ''}
                      </span>
                    </div>
                  </div>
                  {selected && (
                    <Check className="mt-0.5 h-4 w-4 shrink-0 text-blue-600 dark:text-blue-400" />
                  )}
                </button>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
