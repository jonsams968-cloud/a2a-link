import { motion } from "motion/react";
import {
  Command,
  Cpu,
  Laptop,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  ShieldCheck,
  Sun,
} from "lucide-react";
import type { AppMode, AppTheme, NavSection } from "../../types/a2a";

interface SidebarNavProps {
  active: NavSection;
  collapsed: boolean;
  pendingCount: number;
  killActive: boolean;
  mode: AppMode;
  theme: AppTheme;
  onSelect: (section: NavSection) => void;
  onToggleCollapse: () => void;
  onToggleTheme: () => void;
  onOpenCommandPalette: () => void;
}

const PRIMARY_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: typeof ShieldCheck;
}> = [
  { id: "approvals", label: "审批与动态", icon: ShieldCheck },
  { id: "devices", label: "设备与信任", icon: Laptop },
  { id: "capabilities", label: "本机能力", icon: Cpu },
];

export function SidebarNav({
  active,
  collapsed,
  pendingCount,
  killActive,
  mode,
  theme,
  onSelect,
  onToggleCollapse,
  onToggleTheme,
  onOpenCommandPalette,
}: SidebarNavProps) {
  return (
    <aside
      data-sidebar-collapsed={collapsed}
      className="flex h-full shrink-0 flex-col justify-between border-r border-line bg-canvas transition-[width] duration-200 ease-out"
      style={{ width: collapsed ? 58 : 220 }}
    >
      {/* Top brand + collapse button */}
      <div>
        <div className="flex h-13 items-center justify-between px-3">
          {!collapsed && (
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="flex size-7 shrink-0 items-center justify-center rounded-control bg-accent text-[11px] font-bold tracking-tight text-white shadow-btn">
                A2A
              </span>
              <div className="min-w-0">
                <div className="truncate text-[13px] font-semibold text-ink leading-tight">
                  A2A-Link
                </div>
                <div className="truncate text-[11px] text-ink-3 leading-tight">
                  {mode === "live" ? "本机安全控制台" : "离线演示模式"}
                </div>
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={onToggleCollapse}
            title={collapsed ? "展开侧栏" : "收起侧栏"}
            aria-label={collapsed ? "展开侧栏" : "收起侧栏"}
            className="flex size-8 items-center justify-center rounded-control text-ink-3 transition-colors hover:bg-hover hover:text-ink mx-auto"
            style={{ marginLeft: collapsed ? "auto" : undefined, marginRight: collapsed ? "auto" : 0 }}
          >
            {collapsed ? (
              <PanelLeftOpen className="size-4" />
            ) : (
              <PanelLeftClose className="size-4" />
            )}
          </button>
        </div>

        {/* Command quick action pill */}
        <div className="px-2.5 pb-2">
          <button
            type="button"
            onClick={onOpenCommandPalette}
            title="快速指令 (Ctrl/Cmd + K)"
            className={`flex h-8 w-full items-center rounded-control bg-field px-2.5 text-[12px] text-ink-3 shadow-hairline transition-colors hover:bg-hover hover:text-ink-2 ${
              collapsed ? "justify-center" : "justify-between"
            }`}
          >
            <span className="flex items-center gap-2 min-w-0">
              <Command className="size-3.5 shrink-0" />
              {!collapsed && <span className="truncate">快速指令</span>}
            </span>
            {!collapsed && (
              <kbd className="rounded bg-surface px-1.5 py-0.5 font-mono text-[10px] text-ink-3 shadow-hairline">
                ⌘K
              </kbd>
            )}
          </button>
        </div>

        {/* Primary 3 high-frequency entries */}
        <nav aria-label="主导航" className="mt-1 flex flex-col gap-1 px-2">
          {PRIMARY_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = active === item.id;
            const showBadge = item.id === "approvals" && (pendingCount > 0 || killActive);

            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item.id)}
                title={collapsed ? item.label : undefined}
                aria-current={isActive ? "page" : undefined}
                className={`relative flex h-9 items-center gap-2.5 rounded-control px-2.5 text-[13px] font-medium transition-colors ${
                  isActive ? "text-ink" : "text-ink-2 hover:bg-hover hover:text-ink"
                }`}
              >
                {isActive && (
                  <motion.span
                    layoutId="sidebar-active-indicator"
                    transition={{ type: "spring", stiffness: 500, damping: 38 }}
                    className="absolute inset-0 rounded-control bg-surface shadow-btn"
                  />
                )}
                <span
                  className={`relative z-10 flex items-center gap-2.5 min-w-0 flex-1 ${
                    collapsed ? "justify-center" : ""
                  }`}
                >
                  <Icon className={`size-4 shrink-0 ${isActive ? "text-accent-ink" : ""}`} />
                  {!collapsed && <span className="truncate">{item.label}</span>}
                </span>
                {showBadge && !collapsed && (
                  <span
                    className={`relative z-10 shrink-0 rounded-full px-1.5 py-0.5 font-mono text-[10.5px] font-semibold leading-none tabular-nums ${
                      killActive
                        ? "bg-red-tint text-red"
                        : "bg-orange-tint text-orange"
                    }`}
                  >
                    {killActive ? "停" : pendingCount}
                  </span>
                )}
                {showBadge && collapsed && (
                  <span
                    aria-hidden
                    className={`absolute top-1.5 right-1.5 z-20 size-2 rounded-full ring-2 ring-canvas ${
                      killActive ? "bg-red" : "bg-orange"
                    }`}
                  />
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Bottom low-frequency section: Audit & Settings + Theme */}
      <div className="border-t border-line p-2 space-y-1">
        <button
          type="button"
          onClick={() => onSelect("audit")}
          title={collapsed ? "审计与设置" : undefined}
          aria-current={active === "audit" ? "page" : undefined}
          className={`relative flex h-9 w-full items-center gap-2.5 rounded-control px-2.5 text-[13px] font-medium transition-colors ${
            active === "audit" ? "text-ink" : "text-ink-2 hover:bg-hover hover:text-ink"
          }`}
        >
          {active === "audit" && (
            <motion.span
              layoutId="sidebar-active-indicator"
              transition={{ type: "spring", stiffness: 500, damping: 38 }}
              className="absolute inset-0 rounded-control bg-surface shadow-btn"
            />
          )}
          <span
            className={`relative z-10 flex items-center gap-2.5 min-w-0 flex-1 ${
              collapsed ? "justify-center" : ""
            }`}
          >
            <ScrollText className={`size-4 shrink-0 ${active === "audit" ? "text-accent-ink" : ""}`} />
            {!collapsed && <span className="truncate">审计与设置</span>}
          </span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          title={theme === "dark" ? "切换浅色主题" : "切换深空暗色"}
          className={`flex h-8 w-full items-center gap-2.5 rounded-control px-2.5 text-[12px] text-ink-3 transition-colors hover:bg-hover hover:text-ink-2 ${
            collapsed ? "justify-center" : ""
          }`}
        >
          {theme === "dark" ? (
            <Sun className="size-3.5 shrink-0" />
          ) : (
            <Moon className="size-3.5 shrink-0" />
          )}
          {!collapsed && (
            <span className="truncate">
              {theme === "dark" ? "浅色外观" : "深空暗色"}
            </span>
          )}
        </button>
      </div>
    </aside>
  );
}
