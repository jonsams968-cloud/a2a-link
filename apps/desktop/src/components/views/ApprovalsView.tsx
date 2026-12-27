import { AnimatePresence, motion } from "motion/react";
import { ArrowRight, CheckCircle2, OctagonAlert, RotateCcw, ShieldOff } from "lucide-react";
import type { AuditEventRow, NodeStatusResponse, PendingApproval } from "../../types/a2a";
import { formatRelativeTime, humanizeAuditRow } from "../../lib/humanize";
import { ApprovalCard } from "../primitives/ApprovalCard";
import { Button } from "../primitives/Button";
import { LivePulseDot, PixelLoader } from "../primitives/ThinkingLoader";

interface ApprovalsViewProps {
  status: NodeStatusResponse;
  approvals: PendingApproval[];
  approvalSyncedAtMs: number;
  recentAudit: AuditEventRow[];
  busyKill: boolean;
  shortcutsDisabled?: boolean;
  onDecideApproval: (approvalId: string, decision: "allow_once" | "deny") => Promise<void>;
  onEngageKill: () => Promise<void>;
  onResumeNode: () => Promise<void>;
  onOpenAudit: () => void;
}

export function ApprovalsView({
  status,
  approvals,
  approvalSyncedAtMs,
  recentAudit,
  busyKill,
  shortcutsDisabled = false,
  onDecideApproval,
  onEngageKill,
  onResumeNode,
  onOpenAudit,
}: ApprovalsViewProps) {
  const killActive = status.kill_switch.active;
  const relayState = status.relay.state || "unknown";
  const relayConnected = relayState === "connected" && !killActive;

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      {/* Top Safety Status Bar: compact by default, full-width alert ONLY when Kill Switch is active */}
      {killActive ? (
        <motion.section
          initial={{ opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          className="rounded-card bg-red-tint p-4 shadow-hairline border border-red/25"
        >
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-start gap-3">
              <div className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-control bg-red text-white">
                <OctagonAlert className="size-4" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-[14px] font-semibold text-red">
                    节点处于紧急急停状态（PAUSED）
                  </h2>
                  <span className="rounded-chip bg-red/15 px-2 py-0.5 text-[11px] font-medium text-red">
                    已阻断所有远端调用
                  </span>
                </div>
                <p className="mt-0.5 text-[12.5px] text-ink-2">
                  Relay 连接已断开且活跃会话已清空。
                  {status.kill_switch.reason ? `原因：${status.kill_switch.reason}` : ""}
                </p>
              </div>
            </div>
            <Button
              variant="success"
              size="sm"
              disabled={busyKill}
              onClick={() => void onResumeNode()}
            >
              <RotateCcw className="size-3.5" />
              <span>恢复节点连接</span>
            </Button>
          </div>
        </motion.section>
      ) : (
        <section className="flex flex-wrap items-center justify-between gap-3 rounded-card bg-surface px-4 py-2.5 shadow-card">
          <div className="flex items-center gap-3 min-w-0">
            <LivePulseDot tone={relayConnected ? "ok" : "warn"} />
            <div className="flex flex-wrap items-center gap-2 text-[13px]">
              <span className="font-medium text-ink">
                {relayConnected ? "节点安全运行中" : `Relay 状态：${relayState}`}
              </span>
              <span className="text-ink-3">·</span>
              <span className="text-ink-2 tabular-nums">
                活跃会话 {status.sessions.active_server_sessions}
              </span>
              <span className="text-ink-3">·</span>
              <span className="text-ink-2 tabular-nums">
                已信任设备 {status.counts.peers} 台
              </span>
            </div>
          </div>

          <Button
            variant="ghost"
            size="xs"
            disabled={busyKill}
            onClick={() => void onEngageKill()}
            className="text-red hover:bg-red-tint hover:text-red"
          >
            <ShieldOff className="size-3.5" />
            <span>紧急急停</span>
          </Button>
        </section>
      )}

      {/* Center Focus Area: ApprovalCard Queue or Calm Empty State */}
      <section aria-label="人工审批队列" className="space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <h1 className="text-[15px] font-semibold tracking-tight text-ink">
              待审批操作
            </h1>
            {approvals.length > 0 && (
              <span className="rounded-full bg-orange-tint px-2 py-0.5 font-mono text-[11px] font-semibold text-orange tabular-nums">
                {approvals.length} 项待处理
              </span>
            )}
          </div>
          {approvals.length > 0 && (
            <div className="flex items-center gap-2 text-[12px] text-ink-3">
              <PixelLoader variant="dots" toneClass="bg-ink-3" />
              <span>快捷键 Y 允许 / N 拒绝</span>
            </div>
          )}
        </div>

        <AnimatePresence mode="popLayout">
          {approvals.length > 0 ? (
            <div className="space-y-3">
              {approvals.map((item, idx) => (
                <ApprovalCard
                  key={item.approval_id}
                  item={item}
                  syncedAtMs={approvalSyncedAtMs}
                  isPrimary={idx === 0}
                  shortcutsDisabled={shortcutsDisabled}
                  onDecide={onDecideApproval}
                />
              ))}
            </div>
          ) : (
            <motion.div
              key="empty-approvals"
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              className="rounded-card bg-surface p-7 text-center shadow-card"
            >
              <div className="mx-auto flex size-10 items-center justify-center rounded-full bg-green-tint text-green">
                <CheckCircle2 className="size-5" />
              </div>
              <h2 className="mt-3 text-[14.5px] font-semibold text-ink">
                节点安全守护中 · 暂无待审批高危操作
              </h2>
              <p className="mx-auto mt-1 max-w-md text-[12.5px] text-ink-2">
                所有跨节点算力任务或高敏操作都会在此即时弹出审批卡片，未确认或超时将严格 fail-closed 阻断。
              </p>

              {/* Latest 3 human-readable activities */}
              {recentAudit.length > 0 && (
                <div className="mt-6 text-left border-t border-line pt-4">
                  <div className="mb-2.5 flex items-center justify-between">
                    <span className="text-[12px] font-medium text-ink-3">
                      最近动态
                    </span>
                    <button
                      type="button"
                      onClick={onOpenAudit}
                      className="inline-flex items-center gap-1 text-[12px] font-medium text-accent-ink hover:underline"
                    >
                      <span>查看完整审计</span>
                      <ArrowRight className="size-3" />
                    </button>
                  </div>
                  <ul className="space-y-1.5">
                    {recentAudit.slice(0, 3).map((row) => {
                      const human = humanizeAuditRow(row);
                      const badgeColor =
                        human.tone === "ok"
                          ? "bg-green-tint text-green"
                          : human.tone === "danger"
                            ? "bg-red-tint text-red"
                            : human.tone === "warn"
                              ? "bg-orange-tint text-orange"
                              : "bg-hover text-ink-2";

                      return (
                        <li
                          key={row.sequence}
                          className="flex items-center justify-between gap-3 rounded-control bg-inset px-3 py-2 text-[12.5px]"
                        >
                          <div className="min-w-0 truncate">
                            <span className="font-medium text-ink">
                              {human.actorLabel}
                            </span>
                            <span className="mx-1.5 text-ink-3">·</span>
                            <span className="text-ink-2">{human.title}</span>
                          </div>
                          <div className="flex shrink-0 items-center gap-2">
                            <span className={`rounded-chip px-2 py-0.5 text-[11px] font-medium ${badgeColor}`}>
                              {human.outcomeLabel}
                            </span>
                            <span className="text-[11.5px] text-ink-3 tabular-nums">
                              {formatRelativeTime(row.event.occurred_at)}
                            </span>
                          </div>
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}
            </motion.div>
          )}
        </AnimatePresence>
      </section>
    </div>
  );
}
