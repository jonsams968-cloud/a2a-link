import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Cpu,
  Laptop,
  Moon,
  Plus,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
} from "lucide-react";
import type { AppMode, AppTheme } from "../../types/a2a";

export interface QuickAction {
  id: string;
  label: string;
  hint: string;
  icon: typeof ShieldCheck;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  mode: AppMode;
  theme: AppTheme;
  killActive: boolean;
  onClose: () => void;
  onNavigate: (section: "approvals" | "devices" | "capabilities" | "audit") => void;
  onOpenPairModal: () => void;
  onToggleKillSwitch: () => void;
  onToggleTheme: () => void;
  onProbeLocal: () => void;
  onSimulateApproval?: () => void;
}

export function CommandPalette({
  open,
  mode,
  theme,
  killActive,
  onClose,
  onNavigate,
  onOpenPairModal,
  onToggleKillSwitch,
  onToggleTheme,
  onProbeLocal,
  onSimulateApproval,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");

  useEffect(() => {
    if (open) setQuery("");
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, open]);

  const actions = useMemo<QuickAction[]>(() => {
    const list: QuickAction[] = [
      {
        id: "nav-approvals",
        label: "前往审批与动态",
        hint: "首页 · 查看待审批与实时安全状态",
        icon: ShieldCheck,
        run: () => onNavigate("approvals"),
      },
      {
        id: "nav-devices",
        label: "前往设备与信任",
        hint: "查看已配对设备与撤销信任",
        icon: Laptop,
        run: () => onNavigate("devices"),
      },
      {
        id: "open-pair",
        label: "配对新设备（二维码 / 配对码）",
        hint: "生成一次性配对码或导入对端码",
        icon: Plus,
        run: onOpenPairModal,
      },
      {
        id: "nav-capabilities",
        label: "前往本机能力",
        hint: "AI Agent / 只读共享目录 / 受控算力",
        icon: Cpu,
        run: () => onNavigate("capabilities"),
      },
      {
        id: "nav-audit",
        label: "前往审计与设置",
        hint: "签名审计追踪与节点外观偏好",
        icon: ScrollText,
        run: () => onNavigate("audit"),
      },
      {
        id: "toggle-kill",
        label: killActive ? "解除急停，恢复节点连接" : "触发紧急急停 (Kill Switch)",
        hint: killActive ? "恢复 Relay 与正常会话" : "立即断开 Relay 并拒绝远端请求",
        icon: ShieldAlert,
        run: onToggleKillSwitch,
      },
      {
        id: "probe-local",
        label: "重新探测本机 a2a-node 控制面",
        hint: "自动扫描 127.0.0.1 control-api.json",
        icon: RefreshCw,
        run: onProbeLocal,
      },
      {
        id: "toggle-theme",
        label: theme === "dark" ? "切换为浅色主题" : "切换为深空暗色主题",
        hint: "Beautiful UI 视觉外观",
        icon: theme === "dark" ? Sun : Moon,
        run: onToggleTheme,
      },
    ];
    if (mode === "demo" && onSimulateApproval) {
      list.splice(1, 0, {
        id: "sim-approval",
        label: "模拟收到一条跨节点审批请求",
        hint: "离线演示模式 · 体验 ApprovalCard 与原生通知",
        icon: Sparkles,
        run: onSimulateApproval,
      });
    }
    return list;
  }, [
    killActive,
    mode,
    onNavigate,
    onOpenPairModal,
    onProbeLocal,
    onSimulateApproval,
    onToggleKillSwitch,
    onToggleTheme,
    theme,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter(
      (a) => a.label.toLowerCase().includes(q) || a.hint.toLowerCase().includes(q),
    );
  }, [actions, query]);

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.14 }}
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 pt-[14vh] px-4 backdrop-blur-[2px]"
          onClick={onClose}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: -6 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -6 }}
            transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-lg overflow-hidden rounded-window bg-surface shadow-overlay"
          >
            <div className="flex items-center gap-2.5 border-b border-line px-3.5 py-2.5">
              <Search className="size-4 shrink-0 text-ink-3" />
              <input
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="输入指令、页面或操作..."
                className="w-full bg-transparent text-[13.5px] text-ink placeholder:text-ink-3"
              />
              <kbd className="rounded bg-inset px-1.5 py-0.5 font-mono text-[10.5px] text-ink-3">
                ESC
              </kbd>
            </div>
            <div className="max-h-72 overflow-y-auto p-1.5">
              {filtered.length === 0 ? (
                <div className="px-3 py-6 text-center text-[12.5px] text-ink-3">
                  无匹配指令
                </div>
              ) : (
                filtered.map((item) => {
                  const Icon = item.icon;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        item.run();
                        onClose();
                      }}
                      className="flex w-full items-center gap-3 rounded-control px-3 py-2 text-left transition-colors hover:bg-hover"
                    >
                      <Icon className="size-4 shrink-0 text-ink-2" />
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[13px] font-medium text-ink">
                          {item.label}
                        </div>
                        <div className="truncate text-[11.5px] text-ink-3">
                          {item.hint}
                        </div>
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
