import { CornerDownRight, GitBranch, Terminal } from 'lucide-react'
import type { ProcessNode } from '../types'

interface ProcessTreeProps {
  nodes: ProcessNode[]
}

export function ProcessTree({ nodes }: ProcessTreeProps) {
  if (!nodes || nodes.length === 0) return null

  return (
    <div className="mt-3 hl-inset px-4 py-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 border-b pb-2 hl-divider">
        <div className="flex items-center gap-2 text-sm font-semibold hl-text-primary">
          <GitBranch className="h-[18px] w-[18px] text-red-600 dark:text-red-400" />
          <span>进程父子调用链（/proc/&lt;pid&gt;/stat 纯 Rust 逐级回溯）</span>
        </div>
        <span className="text-[13px] tabular-nums hl-text-muted">
          共 {nodes.length} 层调用路径
        </span>
      </div>

      <ol className="space-y-1.5">
        {nodes.map((node, idx) => {
          const isLeaf = idx === nodes.length - 1
          return (
            <li
              key={`${node.pid}-${idx}`}
              style={{ paddingLeft: `${Math.min(idx, 5) * 18}px` }}
            >
              <div
                className={`border-l-2 py-1.5 pl-3 pr-2.5 ${
                  isLeaf
                    ? 'border-red-600 bg-red-500/[0.06] dark:border-red-400 dark:bg-red-500/10'
                    : 'border-slate-300 dark:border-slate-700'
                }`}
              >
                <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-sm">
                  <span className="inline-flex items-center gap-1.5 font-semibold hl-text-primary">
                    {idx > 0 && (
                      <CornerDownRight className="h-4 w-4 shrink-0 hl-text-muted" />
                    )}
                    <span className="hl-mono text-xs hl-text-muted">L{idx + 1}</span>
                    <Terminal
                      className={`h-4 w-4 shrink-0 ${
                        isLeaf ? 'text-red-600 dark:text-red-400' : 'hl-text-muted'
                      }`}
                    />
                    <span>{node.comm}</span>
                  </span>

                  <span
                    className={`hl-mono text-[13px] tabular-nums ${
                      isLeaf
                        ? 'font-semibold text-red-700 dark:text-red-300'
                        : 'hl-text-secondary'
                    }`}
                  >
                    PID {node.pid}
                  </span>

                  <span className="hl-mono text-[13px] tabular-nums hl-text-muted">
                    PPID {node.ppid}
                  </span>

                  <span className="text-[13px] hl-text-secondary">
                    用户 {node.user}
                  </span>

                  {isLeaf && (
                    <span className="rounded bg-red-600/12 px-2 py-0.5 text-xs font-semibold text-red-700 dark:bg-red-500/20 dark:text-red-300">
                      异常末端进程
                    </span>
                  )}
                </div>

                <div className="mt-1 flex flex-wrap items-baseline gap-x-4 gap-y-0.5 break-all hl-mono text-[13px] leading-snug">
                  <span className="hl-text-primary">{node.cmdline}</span>
                  {node.exe && (
                    <span className="text-xs hl-text-muted">路径：{node.exe}</span>
                  )}
                </div>
              </div>
            </li>
          )
        })}
      </ol>
    </div>
  )
}
