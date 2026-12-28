import { useEffect, useMemo, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  FlaskConical,
  Link2,
  Moon,
  RefreshCw,
  Search,
  ShieldAlert,
  Sun,
} from "lucide-react";
import type {
  AppMode,
  AppTheme,
  AuditEventRow,
  AuditResponse,
  AuditSettingsTab,
  ControlApiDiscovery,
  NodeStatusResponse,
} from "../../types/a2a";
import { formatRelativeTime, humanizeAuditRow } from "../../lib/humanize";
import { Button } from "../primitives/Button";
import { ToggleSwitch } from "../primitives/ToggleSwitch";

interface AuditSettingsViewProps {
  tab: AuditSettingsTab;
  onChangeTab: (tab: AuditSettingsTab) => void;
  audit: AuditResponse;
  status: NodeStatusResponse;
  mode: AppMode;
  theme: AppTheme;
  nodeUrl?: string;
  discovery?: ControlApiDiscovery;
  autostart: boolean;
  minimizeToTray: boolean;
  onToggleTheme: () => void;
  onToggleAutostart: (next: boolean) => Promise<void>;
  onToggleMinimizeToTray: (next: boolean) => Promise<void>;
  onReloadAudit: () => Promise<void>;
  onSwitchMode: (mode: AppMode) => Promise<void>;
  onConnectManual: (url: string, token: string) => Promise<void>;
}

export function AuditSettingsView({
  tab,
  onChangeTab,
  audit,
  status,
  mode,
  theme,
  nodeUrl,
  discovery,
  autostart,
  minimizeToTray,
  onToggleTheme,
  onToggleAutostart,
  onToggleMinimizeToTray,
  onReloadAudit,
  onSwitchMode,
  onConnectManual,
}: AuditSettingsViewProps) {
  const [kindFilter, setKindFilter] = useState<string>("all");
  const [searchText, setSearchText] = useState("");
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);
  const [showNodeDetails, setShowNodeDetails] = useState(false);

  const [manualUrl, setManualUrl] = useState(nodeUrl || "http://127.0.0.1:41234");
  const [manualToken, setManualToken] = useState("");
  const [connectError, setConnectError] = useState<string | null>(null);
  const [connecting, setConnecting] = useState(false);

  useEffect(() => {
    if (nodeUrl) setManualUrl(nodeUrl);
  }, [nodeUrl]);

  const filteredRows = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return audit.events.filter((row: AuditEventRow) => {
      const human = humanizeAuditRow(row);
      if (kindFilter !== "all" && human.category !== kindFilter) return false;
      if (!q) return true;
      const haystack = [
        human.title,
        human.actorLabel,
        row.event.event_name,
        row.event.task_id || "",
        row.event.trace_id || "",
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [audit.events, kindFilter, searchText]);

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setConnectError(null);
    setConnecting(true);
    try {
      await onConnectManual(manualUrl, manualToken);
      setManualToken("");
    } catch (err) {
      setConnectError(err instanceof Error ? err.message : "连接失败");
    } finally {
      setConnecting(false);
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      {/* Header + Segmented Switch */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[15px] font-semibold tracking-tight text-ink">
            审计与设置
          </h1>
          <p className="text-[12.5px] text-ink-2">
            查看签名防篡改审计链路，或配置节点连接、托盘与桌面外观。
          </p>
        </div>

        <div className="grid grid-cols-2 gap-1 rounded-control bg-inset p-1 shadow-hairline">
          <button
            type="button"
            onClick={() => onChangeTab("trace")}
            className={`h-7 rounded-[6px] px-3 text-[12.5px] font-medium transition-colors ${
              tab === "trace" ? "bg-surface text-ink shadow-btn" : "text-ink-2 hover:text-ink"
            }`}
          >
            签名审计追踪
          </button>
          <button
            type="button"
            onClick={() => onChangeTab("settings")}
            className={`h-7 rounded-[6px] px-3 text-[12.5px] font-medium transition-colors ${
              tab === "settings" ? "bg-surface text-ink shadow-btn" : "text-ink-2 hover:text-ink"
            }`}
          >
            节点与外观设置
          </button>
        </div>
      </div>

      {tab === "trace" ? (
        <section className="rounded-card bg-surface shadow-card overflow-hidden">
          {/* Trace top bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
            <div className="flex items-center gap-2">
              {audit.verified ? (
                <span className="inline-flex items-center gap-1.5 rounded-chip bg-green-tint px-2 py-0.5 text-[11.5px] font-medium text-green">
                  <CheckCircle2 className="size-3.5" />
                  <span>签名链完整 · Verified</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 rounded-chip bg-red-tint px-2 py-0.5 text-[11.5px] font-medium text-red">
                  <ShieldAlert className="size-3.5" />
                  <span>签名链异常</span>
                </span>
              )}
              <span className="text-[12px] text-ink-3 tabular-nums">
                共 {audit.total_events} 条记录
              </span>
            </div>

            <div className="flex items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 size-3.5 text-ink-3" />
                <input
                  value={searchText}
                  onChange={(e) => setSearchText(e.target.value)}
                  placeholder="搜索设备、事件或 Trace..."
                  className="h-7.5 w-48 rounded-control bg-field pl-8 pr-2.5 text-[12px] text-ink shadow-hairline placeholder:text-ink-3"
                />
              </div>

              <select
                value={kindFilter}
                onChange={(e) => setKindFilter(e.target.value)}
                className="h-7.5 rounded-control bg-field px-2 text-[12px] text-ink shadow-hairline"
              >
                <option value="all">全部事件</option>
                <option value="approval">人工审批</option>
                <option value="policy">能力调用与策略</option>
                <option value="control">急停与控制面</option>
                <option value="pairing">设备配对</option>
              </select>

              <Button variant="secondary" size="xs" onClick={() => void onReloadAudit()}>
                <RefreshCw className="size-3" />
                <span>重验</span>
              </Button>
            </div>
          </div>

          {/* Execution Trace timeline list */}
          <div className="divide-y divide-line-soft">
            {filteredRows.length === 0 ? (
              <div className="px-4 py-10 text-center text-[12.5px] text-ink-3">
                暂无匹配的签名审计记录。
              </div>
            ) : (
              filteredRows.map((row, idx) => {
                const human = humanizeAuditRow(row);
                const expanded = expandedSeq === row.sequence;
                const isFirst = idx === 0;
                const isLast = idx === filteredRows.length - 1;
                const badgeClass =
                  human.tone === "ok"
                    ? "bg-green-tint text-green"
                    : human.tone === "danger"
                      ? "bg-red-tint text-red"
                      : human.tone === "warn"
                        ? "bg-orange-tint text-orange"
                        : "bg-hover text-ink-2";

                return (
                  <div
                    key={row.sequence}
                    className={row.isNew ? "animate-new-row" : undefined}
                  >
                    <button
                      type="button"
                      onClick={() => setExpandedSeq(expanded ? null : row.sequence)}
                      aria-expanded={expanded}
                      className="flex w-full items-stretch gap-3 px-4 text-left transition-colors hover:bg-hover"
                    >
                      {/* Timeline rail connector + semantic dot */}
                      <div className="relative flex w-4 shrink-0 items-center justify-center">
                        {!isFirst && (
                          <span
                            aria-hidden
                            className="absolute top-0 bottom-1/2 left-1/2 w-px -translate-x-1/2 bg-line"
                          />
                        )}
                        {(!isLast || expanded) && (
                          <span
                            aria-hidden
                            className="absolute top-1/2 bottom-0 left-1/2 w-px -translate-x-1/2 bg-line"
                          />
                        )}
                        <span
                          className={`relative z-10 size-2 rounded-full ring-2 ring-surface ${
                            human.tone === "ok"
                              ? "bg-green"
                              : human.tone === "danger"
                                ? "bg-red"
                                : human.tone === "warn"
                                  ? "bg-orange"
                                  : "bg-ink-3"
                          }`}
                        />
                      </div>

                      <div className="min-w-0 flex-1 py-2.5">
                        <div className="flex items-center gap-2">
                          <span className="truncate text-[13px] font-medium text-ink">
                            {human.title}
                          </span>
                          <span className="hidden text-[12px] text-ink-3 truncate sm:inline">
                            · {human.actorLabel}
                          </span>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-2.5 py-2.5">
                        <span className={`rounded-chip px-2 py-0.5 text-[11px] font-medium ${badgeClass}`}>
                          {human.outcomeLabel}
                        </span>
                        <span className="w-16 text-right text-[11.5px] text-ink-3 tabular-nums">
                          {formatRelativeTime(row.event.occurred_at)}
                        </span>
                        <ChevronDown
                          className={`size-3.5 text-ink-3 transition-transform duration-150 ${
                            expanded ? "rotate-180" : ""
                          }`}
                        />
                      </div>
                    </button>

                    {expanded && (
                      <div className="bg-inset px-4 py-3 border-t border-line-soft space-y-2">
                        <div className="grid grid-cols-1 gap-1.5 font-mono text-[11.5px] text-ink-2 sm:grid-cols-2">
                          <div>
                            <span className="text-ink-3">sequence: </span>#{row.sequence}
                          </div>
                          <div>
                            <span className="text-ink-3">event_name: </span>
                            {row.event.event_name}
                          </div>
                          <div className="truncate">
                            <span className="text-ink-3">occurred_at: </span>
                            {row.event.occurred_at}
                          </div>
                          <div className="truncate">
                            <span className="text-ink-3">task / trace: </span>
                            {row.event.task_id || row.event.trace_id || "-"}
                          </div>
                          {row.event.event_hash && (
                            <div className="truncate sm:col-span-2">
                              <span className="text-ink-3">event_hash: </span>
                              <span data-selectable="true">{row.event.event_hash}</span>
                            </div>
                          )}
                        </div>
                        <pre
                          data-selectable="true"
                          className="max-h-40 overflow-auto rounded-control bg-page p-2.5 font-mono text-[11px] text-ink-2 shadow-hairline"
                        >
                          {JSON.stringify(row, null, 2)}
                        </pre>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </section>
      ) : (
        <div className="space-y-4">
          {/* Appearance & Desktop Behavior */}
          <section className="rounded-card bg-surface p-4 shadow-card space-y-3">
            <h2 className="text-[13.5px] font-semibold text-ink">外观与桌面行为</h2>

            <div className="divide-y divide-line-soft rounded-control bg-inset shadow-hairline">
              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <div>
                  <div className="text-[13px] font-medium text-ink">界面主题</div>
                  <div className="text-[12px] text-ink-3">
                    默认深空暗色，支持一键切换高对比浅色模式
                  </div>
                </div>
                <Button variant="secondary" size="xs" onClick={onToggleTheme}>
                  {theme === "dark" ? (
                    <>
                      <Moon className="size-3.5" />
                      <span>深空暗色</span>
                    </>
                  ) : (
                    <>
                      <Sun className="size-3.5" />
                      <span>明快浅色</span>
                    </>
                  )}
                </Button>
              </div>

              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <div>
                  <div className="text-[13px] font-medium text-ink">关闭窗口时最小化到系统托盘</div>
                  <div className="text-[12px] text-ink-3">
                    保持后台待命监听跨节点审批请求并弹出系统通知
                  </div>
                </div>
                <ToggleSwitch
                  checked={minimizeToTray}
                  label="关闭窗口时最小化到系统托盘"
                  onChange={(next) => void onToggleMinimizeToTray(next)}
                />
              </div>

              <div className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <div>
                  <div className="text-[13px] font-medium text-ink">开机自动启动</div>
                  <div className="text-[12px] text-ink-3">
                    登录桌面环境后自动驻留系统托盘
                  </div>
                </div>
                <ToggleSwitch
                  checked={autostart}
                  label="开机自动启动"
                  onChange={(next) => void onToggleAutostart(next)}
                />
              </div>
            </div>
          </section>

          {/* Node Connection & Mode Switch */}
          <section className="rounded-card bg-surface p-4 shadow-card space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-[13.5px] font-semibold text-ink">运行模式与本机节点连接</h2>
                <p className="text-[12px] text-ink-2">
                  仅允许连接回环地址（127.0.0.1 / [::1]），Bearer 令牌只驻留 Rust 内存。
                </p>
              </div>

              <div className="flex items-center gap-1.5">
                <Button
                  variant={mode === "demo" ? "accent" : "secondary"}
                  size="xs"
                  onClick={() => void onSwitchMode("demo")}
                >
                  <FlaskConical className="size-3" />
                  <span>离线演示模式</span>
                </Button>
                <Button
                  variant={mode === "live" ? "accent" : "secondary"}
                  size="xs"
                  onClick={() => void onSwitchMode("live")}
                >
                  <Link2 className="size-3" />
                  <span>真实本机节点</span>
                </Button>
              </div>
            </div>

            <form onSubmit={(e) => void handleManualSubmit(e)} className="grid grid-cols-1 gap-2.5 sm:grid-cols-12">
              <input
                value={manualUrl}
                onChange={(e) => setManualUrl(e.target.value)}
                placeholder="http://127.0.0.1:41234"
                className="h-8.5 rounded-control bg-field px-3 font-mono text-[12px] text-ink shadow-hairline sm:col-span-5"
              />
              <input
                type="password"
                autoComplete="off"
                value={manualToken}
                onChange={(e) => setManualToken(e.target.value)}
                placeholder="粘贴 control-api.json 的 Bearer Token"
                className="h-8.5 rounded-control bg-field px-3 font-mono text-[12px] text-ink shadow-hairline sm:col-span-5"
              />
              <Button
                type="submit"
                variant="primary"
                size="sm"
                disabled={connecting}
                className="sm:col-span-2"
              >
                {connecting ? "连接中..." : "连接节点"}
              </Button>
            </form>

            {connectError && (
              <div className="rounded-control bg-red-tint px-3 py-2 text-[12px] text-red">
                {connectError}
              </div>
            )}

            {/* Collapsible Node Diagnostics Drawer */}
            <div className="pt-1">
              <button
                type="button"
                onClick={() => setShowNodeDetails((v) => !v)}
                aria-expanded={showNodeDetails}
                className="inline-flex items-center gap-1.5 text-[12px] text-ink-3 hover:text-ink-2"
              >
                <span>节点详情与底层诊断参数</span>
                <ChevronDown
                  className={`size-3.5 transition-transform duration-200 ${
                    showNodeDetails ? "rotate-180" : ""
                  }`}
                />
              </button>

              {showNodeDetails && (
                <div className="mt-2.5 rounded-control bg-inset p-3 shadow-hairline grid grid-cols-1 gap-1.5 font-mono text-[11.5px] text-ink-2 sm:grid-cols-2">
                  <div className="truncate">
                    <span className="text-ink-3">Org ID: </span>
                    <span data-selectable="true">{status.node.org_id}</span>
                  </div>
                  <div className="truncate">
                    <span className="text-ink-3">Principal / Harness: </span>
                    {status.node.principal_id} / {status.node.harness_id}
                  </div>
                  <div className="truncate sm:col-span-2">
                    <span className="text-ink-3">Key Fingerprint: </span>
                    <span data-selectable="true">{status.node.org_key_fingerprint || "-"}</span>
                  </div>
                  <div className="truncate">
                    <span className="text-ink-3">Relay URL: </span>
                    {status.relay.relay_url || "-"}
                  </div>
                  <div className="truncate">
                    <span className="text-ink-3">Oracle Mode: </span>
                    {status.oracle.with_local_oracle
                      ? "local + configured"
                      : status.oracle.configured
                        ? "external"
                        : "none"}
                  </div>
                  {discovery && (
                    <div className="truncate sm:col-span-2">
                      <span className="text-ink-3">control-api.json: </span>
                      {discovery.info_path} (pid={discovery.pid ?? "-"})
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
