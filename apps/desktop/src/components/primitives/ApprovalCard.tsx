import { useEffect, useMemo, useRef, useState } from "react";
import { motion } from "motion/react";
import { Check, ChevronDown, ShieldAlert, Terminal, X } from "lucide-react";
import type { PendingApproval } from "../../types/a2a";
import { formatApprovalSummary } from "../../lib/humanize";
import { Button } from "./Button";
import { PixelLoader, ShimmerText } from "./ThinkingLoader";

export type ApprovalResolution = "waiting" | "sending" | "approved" | "denied" | "expired";

interface ApprovalCardProps {
  item: PendingApproval;
  syncedAtMs: number;
  isPrimary?: boolean;
  shortcutsDisabled?: boolean;
  onDecide: (approvalId: string, decision: "allow_once" | "deny") => Promise<void>;
}

export function ApprovalCard({
  item,
  syncedAtMs,
  isPrimary = false,
  shortcutsDisabled = false,
  onDecide,
}: ApprovalCardProps) {
  const [resolution, setResolution] = useState<ApprovalResolution>("waiting");
  const [showTechDetails, setShowTechDetails] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const initialRemainingMs = useMemo(() => {
    if (typeof item.remaining_ms === "number") return Math.max(0, item.remaining_ms);
    const parsed = Date.parse(item.expires_at);
    return Number.isFinite(parsed) ? Math.max(0, parsed - Date.now()) : 60_000;
  }, [item.expires_at, item.remaining_ms]);

  const totalTtlMs = useMemo(() => {
    if (typeof item.total_ttl_ms === "number" && item.total_ttl_ms > 0) {
      return item.total_ttl_ms;
    }
    return Math.max(initialRemainingMs, 60_000);
  }, [initialRemainingMs, item.total_ttl_ms]);

  const [remainingMs, setRemainingMs] = useState<number>(initialRemainingMs);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    if (resolution !== "waiting") return;
    let active = true;
    const tick = () => {
      if (!active) return;
      const elapsed = Math.max(0, Date.now() - syncedAtMs);
      const next = Math.max(0, initialRemainingMs - elapsed);
      setRemainingMs(next);
      if (next <= 0) {
        setResolution("expired");
        return;
      }
      rafRef.current = requestAnimationFrame(tick);
    };
    rafRef.current = requestAnimationFrame(tick);
    return () => {
      active = false;
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
    };
  }, [initialRemainingMs, resolution, syncedAtMs]);

  const remainingSec = Math.ceil(remainingMs / 1000);
  const progressPct = Math.max(0, Math.min(100, (remainingMs / totalTtlMs) * 100));
  const isUrgent = remainingSec <= 10 && resolution === "waiting";
  const summary = useMemo(() => formatApprovalSummary(item), [item]);

  const submitRef = useRef<(decision: "allow_once" | "deny") => Promise<void>>(async () => {});
  const submit = async (decision: "allow_once" | "deny") => {
    if (resolution !== "waiting") return;
    setErrorMsg(null);
    setResolution("sending");
    try {
      await onDecide(item.approval_id, decision);
      setResolution(decision === "allow_once" ? "approved" : "denied");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "提交失败");
      setResolution("waiting");
    }
  };
  submitRef.current = submit;

  // Keyboard Y / N shortcut on the primary card when no text input or modal/palette is active
  useEffect(() => {
    if (!isPrimary || resolution !== "waiting" || shortcutsDisabled) return;
    const onKeyDown = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable)
      ) {
        return;
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "y" || e.key === "Y") {
        e.preventDefault();
        void submitRef.current("allow_once");
      } else if (e.key === "n" || e.key === "N") {
        e.preventDefault();
        void submitRef.current("deny");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isPrimary, resolution, shortcutsDisabled]);

  if (resolution === "approved" || resolution === "denied") {
    const allowed = resolution === "approved";
    return (
      <motion.div
        layout
        initial={{ opacity: 0.9, scale: 0.99 }}
        animate={{ opacity: 1, scale: 1 }}
        exit={{ opacity: 0, height: 0, marginBottom: 0, transition: { duration: 0.24 } }}
        className="flex items-center justify-between gap-3 rounded-card bg-inset px-4 py-3 shadow-hairline"
      >
        <div className="flex items-center gap-2.5">
          <span
            className={`flex size-5 items-center justify-center rounded-full ${
              allowed ? "bg-green-tint text-green" : "bg-red-tint text-red"
            }`}
          >
            {allowed ? <Check className="size-3" /> : <X className="size-3" />}
          </span>
          <span className="text-[13px] font-medium text-ink">
            {allowed
              ? `已签发一次性执行票据 · ${item.job_id || item.operation}`
              : `已拒绝操作 · ${item.job_id || item.operation}`}
          </span>
        </div>
        <span className="text-[12px] text-ink-3 tabular-nums">已写入签名审计</span>
      </motion.div>
    );
  }

  return (
    <motion.article
      layout
      initial={{ opacity: 0, y: 12, scale: 0.985 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      exit={{ opacity: 0, y: -8, scale: 0.98, transition: { duration: 0.2 } }}
      transition={{ type: "spring", stiffness: 420, damping: 32, mass: 0.85 }}
      className="relative overflow-hidden rounded-card bg-surface shadow-card"
      data-approval-id={item.approval_id}
    >
      {/* 60fps continuous countdown progress bar along top edge */}
      <div className="h-[3px] w-full bg-inset overflow-hidden">
        <div
          className={`h-full transition-colors duration-300 ${
            resolution === "expired"
              ? "bg-red/60"
              : isUrgent
                ? "bg-red animate-urgent-breath"
                : "bg-accent"
          }`}
          style={{ width: `${progressPct}%` }}
        />
      </div>

      {/* Top status strip */}
      <div
        className={`flex items-center justify-between gap-2 px-4 py-2 text-[12px] border-b border-line ${
          resolution === "expired"
            ? "bg-orange-tint text-orange"
            : isUrgent
              ? "bg-red-tint text-red"
              : "bg-inset text-ink-2"
        }`}
      >
        <div className="flex items-center gap-2 min-w-0">
          {resolution === "waiting" ? (
            <PixelLoader
              variant="orbit"
              toneClass={isUrgent ? "bg-red" : "bg-accent"}
            />
          ) : (
            <ShieldAlert className="size-3.5 shrink-0" />
          )}
          <span className="truncate font-medium">
            {resolution === "expired"
              ? "审批超时，已严格 Fail-Closed 阻断本次请求"
              : resolution === "sending"
                ? "正在本机签名并回传单次票据..."
                : `${summary.riskLabel} · 仅绑定本次参数摘要`}
          </span>
        </div>

        <span
          className={`shrink-0 font-mono text-[12px] font-medium tabular-nums ${
            isUrgent ? "text-red animate-urgent-breath" : ""
          }`}
        >
          {resolution === "expired"
            ? "已超时"
            : `${Math.floor(Math.max(0, remainingSec) / 60)}:${String(Math.max(0, remainingSec) % 60).padStart(2, "0")}`}
        </span>
      </div>

      {/* Primary human-readable content: Who -> Action -> Impact */}
      <div className="p-4">
        <div className="flex items-start justify-between gap-4">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center rounded-chip bg-accent-tint px-2 py-0.5 text-[11.5px] font-medium text-accent-ink">
                {summary.callerName}
              </span>
              {isPrimary && resolution === "waiting" && (
                <span className="rounded-chip bg-hover px-1.5 py-0.5 text-[11px] text-ink-3">
                  焦点请求
                </span>
              )}
            </div>

            <h3 className="text-[15px] font-semibold tracking-tight text-ink">
              {summary.actionTitle}
            </h3>

            <p className="text-[13px] leading-relaxed text-ink-2">
              {summary.impactSummary}
            </p>
          </div>
        </div>

        {errorMsg && (
          <div className="mt-3 rounded-control bg-red-tint px-3 py-2 text-[12px] text-red">
            {errorMsg}
          </div>
        )}

        {/* Action footer + Technical Details Toggle */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 pt-3 border-t border-line-soft">
          <button
            type="button"
            onClick={() => setShowTechDetails((v) => !v)}
            aria-expanded={showTechDetails}
            className="inline-flex items-center gap-1.5 rounded-control px-2 py-1 text-[12px] text-ink-3 transition-colors hover:bg-hover hover:text-ink-2"
          >
            <Terminal className="size-3.5" />
            <span>技术详情 / 原始载荷</span>
            <ChevronDown
              className={`size-3.5 transition-transform duration-200 ${
                showTechDetails ? "rotate-180" : ""
              }`}
            />
          </button>

          {resolution === "sending" ? (
            <div className="flex items-center gap-2 px-2 py-1">
              <PixelLoader variant="drive" toneClass="bg-accent" />
              <ShimmerText className="text-[12.5px] font-medium">正在签名放行</ShimmerText>
            </div>
          ) : resolution === "expired" ? (
            <span className="text-[12px] text-ink-3">请求已安全终止，无需操作</span>
          ) : (
            <div className="flex items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={() => void submit("deny")}
                aria-label="拒绝"
              >
                <span>拒绝</span>
                <kbd className="rounded bg-hover-2 px-1.5 py-0.5 font-mono text-[10.5px] text-ink-3">
                  N
                </kbd>
              </Button>
              <Button
                variant="success"
                size="sm"
                onClick={() => void submit("allow_once")}
                aria-label="允许一次"
              >
                <span>允许一次</span>
                <kbd className="rounded bg-black/20 px-1.5 py-0.5 font-mono text-[10.5px] text-white/90">
                  Y
                </kbd>
              </Button>
            </div>
          )}
        </div>

        {/* Collapsible Technical Details Drawer */}
        {showTechDetails && (
          <div className="mt-3 rounded-control bg-inset p-3 shadow-hairline space-y-2">
            <div className="grid grid-cols-1 gap-1.5 text-[11.5px] font-mono text-ink-2 sm:grid-cols-2">
              <div className="truncate">
                <span className="text-ink-3">approval_id: </span>
                <span data-selectable="true">{item.approval_id}</span>
              </div>
              <div className="truncate">
                <span className="text-ink-3">instance_id: </span>
                <span data-selectable="true">{item.caller_instance_id || "-"}</span>
              </div>
              <div className="truncate sm:col-span-2">
                <span className="text-ink-3">request_hash: </span>
                <span data-selectable="true">{item.request_hash || "-"}</span>
              </div>
            </div>
            <pre
              data-selectable="true"
              className="max-h-40 overflow-auto rounded-control bg-page p-2.5 font-mono text-[11px] leading-relaxed text-ink-2 shadow-hairline"
            >
              {JSON.stringify(item.params_summary || {}, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </motion.article>
  );
}
