import { useEffect, useState } from "react";
import { Bot, ChevronDown, Cpu, FolderLock, Plus, Trash2 } from "lucide-react";
import type {
  AgentsResponse,
  ComputeResponse,
  SurfacesResponse,
} from "../../types/a2a";
import { Button } from "../primitives/Button";

interface CapabilitiesViewProps {
  agents: AgentsResponse;
  surfaces: SurfacesResponse;
  compute: ComputeResponse;
  onSaveAgents: (selectedIds: string[], defaultAgent: string, workdir: string) => Promise<void>;
  onSaveSurfaces: (roots: string[], maxOutputBytes?: number, timeoutMs?: number) => Promise<void>;
}

function ToggleSwitch({
  checked,
  disabled,
  label,
  onChange,
}: {
  checked: boolean;
  disabled?: boolean;
  label: string;
  onChange: (next: boolean) => void;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors duration-150 disabled:opacity-40 ${
        checked ? "bg-accent" : "bg-hover-2 shadow-hairline"
      }`}
    >
      <span
        className={`inline-block size-3.5 rounded-full bg-white shadow transition-transform duration-150 ${
          checked ? "translate-x-[18px]" : "translate-x-[3px]"
        }`}
      />
    </button>
  );
}

export function CapabilitiesView({
  agents,
  surfaces,
  compute,
  onSaveAgents,
  onSaveSurfaces,
}: CapabilitiesViewProps) {
  const [selectedIds, setSelectedIds] = useState<string[]>(() =>
    agents.agents.filter((a) => a.selected).map((a) => a.id),
  );
  const [defaultAgent, setDefaultAgent] = useState<string>(agents.default_agent || "");
  const [workdir, setWorkdir] = useState<string>(agents.allowed_workdir || "");
  const [roots, setRoots] = useState<string[]>(surfaces.surface_roots || []);
  const [newRoot, setNewRoot] = useState("");
  const [maxBytes, setMaxBytes] = useState(String(surfaces.max_output_bytes ?? 262144));
  const [timeoutMs, setTimeoutMs] = useState(String(surfaces.timeout_ms ?? 15000));

  const [expandAgentTech, setExpandAgentTech] = useState(false);
  const [expandSurfaceTech, setExpandSurfaceTech] = useState(false);
  const [expandedComputeId, setExpandedComputeId] = useState<string | null>(null);
  const [savingSection, setSavingSection] = useState<string | null>(null);

  // Keep local drafts synchronized whenever mode switches or backend refreshes props
  useEffect(() => {
    setSelectedIds(agents.agents.filter((a) => a.selected).map((a) => a.id));
    setDefaultAgent(agents.default_agent || "");
    setWorkdir(agents.allowed_workdir || "");
  }, [agents]);

  useEffect(() => {
    setRoots(surfaces.surface_roots || []);
    setMaxBytes(String(surfaces.max_output_bytes ?? 262144));
    setTimeoutMs(String(surfaces.timeout_ms ?? 15000));
  }, [surfaces]);

  const revertAgentsDraft = () => {
    setSelectedIds(agents.agents.filter((a) => a.selected).map((a) => a.id));
    setDefaultAgent(agents.default_agent || "");
    setWorkdir(agents.allowed_workdir || "");
  };

  const revertSurfacesDraft = () => {
    setRoots(surfaces.surface_roots || []);
    setMaxBytes(String(surfaces.max_output_bytes ?? 262144));
    setTimeoutMs(String(surfaces.timeout_ms ?? 15000));
  };

  const toggleAgent = async (agentId: string, nextOn: boolean) => {
    const nextIds = nextOn
      ? Array.from(new Set([...selectedIds, agentId]))
      : selectedIds.filter((id) => id !== agentId);
    const nextDefault = nextIds.includes(defaultAgent) ? defaultAgent : nextIds[0] || "";
    setSelectedIds(nextIds);
    setDefaultAgent(nextDefault);
    setSavingSection("agents");
    try {
      await onSaveAgents(nextIds, nextDefault, workdir);
    } catch {
      revertAgentsDraft();
    } finally {
      setSavingSection(null);
    }
  };

  const handleSaveWorkdir = async () => {
    setSavingSection("agents");
    try {
      await onSaveAgents(selectedIds, defaultAgent, workdir);
    } catch {
      revertAgentsDraft();
    } finally {
      setSavingSection(null);
    }
  };

  const handleAddRoot = async () => {
    const trimmed = newRoot.trim();
    if (!trimmed || roots.includes(trimmed)) return;
    const next = [...roots, trimmed];
    setRoots(next);
    setNewRoot("");
    setSavingSection("surfaces");
    try {
      await onSaveSurfaces(next, Number(maxBytes) || undefined, Number(timeoutMs) || undefined);
    } catch {
      revertSurfacesDraft();
      setNewRoot(trimmed);
    } finally {
      setSavingSection(null);
    }
  };

  const handleRemoveRoot = async (idx: number) => {
    const next = roots.filter((_, i) => i !== idx);
    setRoots(next);
    setSavingSection("surfaces");
    try {
      await onSaveSurfaces(next, Number(maxBytes) || undefined, Number(timeoutMs) || undefined);
    } catch {
      revertSurfacesDraft();
    } finally {
      setSavingSection(null);
    }
  };

  const handleSaveQuota = async () => {
    setSavingSection("surfaces");
    try {
      await onSaveSurfaces(roots, Number(maxBytes) || undefined, Number(timeoutMs) || undefined);
    } catch {
      revertSurfacesDraft();
    } finally {
      setSavingSection(null);
    }
  };

  return (
    <div className="mx-auto max-w-4xl space-y-5">
      <div>
        <h1 className="text-[15px] font-semibold tracking-tight text-ink">
          本机能力与安全护栏
        </h1>
        <p className="text-[12.5px] text-ink-2">
          精确控制允许远端对等设备发现与调用的本机 AI Agent、只读目录和受控算力模板。
        </p>
      </div>

      {/* Group 1: AI Agent Access */}
      <section className="rounded-card bg-surface p-4 shadow-card space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="flex size-8 items-center justify-center rounded-control bg-inset text-accent-ink shadow-hairline">
              <Bot className="size-4" />
            </span>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold text-ink">AI Agent 接入</h2>
                <span className="rounded-chip bg-orange-tint px-2 py-0.5 text-[11px] font-medium text-orange">
                  需审批
                </span>
              </div>
              <p className="text-[12px] text-ink-2">
                允许远端调度已勾选的本机 CLI Agent（严格限制在受控工作目录内）。
              </p>
            </div>
          </div>
          {savingSection === "agents" && (
            <span className="text-[11.5px] text-ink-3">保存中...</span>
          )}
        </div>

        <div className="divide-y divide-line-soft rounded-control bg-inset shadow-hairline">
          {agents.agents.length === 0 ? (
            <div className="px-3.5 py-4 text-[12.5px] text-ink-3">
              未探测到本机 CLI Agent。
            </div>
          ) : (
            agents.agents.map((agent) => {
              const checked = selectedIds.includes(agent.id);
              const isPlaceholder = agent.id === "custom" && !agent.installed && !agent.selected;
              return (
                <div
                  key={agent.id}
                  className="flex items-center justify-between gap-3 px-3.5 py-2.5"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="text-[13px] font-medium text-ink truncate">
                      {agent.display_name || agent.id}
                    </span>
                    <span className="rounded-chip bg-orange-tint px-1.5 py-0.5 text-[10.5px] font-medium text-orange">
                      需审批
                    </span>
                    {defaultAgent === agent.id && checked && (
                      <span className="rounded-chip bg-accent-tint px-1.5 py-0.5 text-[10.5px] font-medium text-accent-ink">
                        默认
                      </span>
                    )}
                  </div>

                  <ToggleSwitch
                    checked={checked}
                    disabled={isPlaceholder}
                    label={`启用 ${agent.display_name || agent.id}`}
                    onChange={(next) => void toggleAgent(agent.id, next)}
                  />
                </div>
              );
            })
          )}
        </div>

        {/* Single-line collapsible technical details */}
        <div>
          <button
            type="button"
            onClick={() => setExpandAgentTech((v) => !v)}
            className="inline-flex items-center gap-1.5 text-[12px] text-ink-3 hover:text-ink-2"
          >
            <span>受控工作目录与版本细节</span>
            <ChevronDown
              className={`size-3.5 transition-transform duration-200 ${
                expandAgentTech ? "rotate-180" : ""
              }`}
            />
          </button>
          {expandAgentTech && (
            <div className="mt-2.5 space-y-2 rounded-control bg-inset p-3 shadow-hairline">
              <div className="flex items-center gap-2">
                <input
                  value={workdir}
                  onChange={(e) => setWorkdir(e.target.value)}
                  placeholder="/path/to/controlled-workdir"
                  className="h-8 flex-1 rounded-control bg-page px-2.5 font-mono text-[12px] text-ink shadow-hairline"
                />
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => void handleSaveWorkdir()}
                >
                  应用目录
                </Button>
              </div>
              <div className="flex flex-wrap gap-3 font-mono text-[11px] text-ink-3">
                {agents.agents.map((a) => (
                  <span key={a.id}>
                    {a.id}: {a.readiness || (a.installed ? "installed" : "missing")} ({a.version || "-"})
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Group 2: Read-Only Shared Folders */}
      <section className="rounded-card bg-surface p-4 shadow-card space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="flex size-8 items-center justify-center rounded-control bg-inset text-green shadow-hairline">
              <FolderLock className="size-4" />
            </span>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold text-ink">只读共享目录</h2>
                <span className="rounded-chip bg-green-tint px-2 py-0.5 text-[11px] font-medium text-green">
                  只读
                </span>
              </div>
              <p className="text-[12px] text-ink-2">
                远端仅可通过隔离 worker 只读访问下方白名单目录，严禁越界写入。
              </p>
            </div>
          </div>
          {savingSection === "surfaces" && (
            <span className="text-[11.5px] text-ink-3">保存中...</span>
          )}
        </div>

        <div className="flex items-center gap-2">
          <input
            value={newRoot}
            onChange={(e) => setNewRoot(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void handleAddRoot();
            }}
            placeholder="输入要共享的只读目录绝对路径..."
            className="h-8 flex-1 rounded-control bg-field px-3 font-mono text-[12px] text-ink shadow-hairline placeholder:text-ink-3"
          />
          <Button variant="secondary" size="sm" onClick={() => void handleAddRoot()}>
            <Plus className="size-3.5" />
            <span>添加目录</span>
          </Button>
        </div>

        <div className="divide-y divide-line-soft rounded-control bg-inset shadow-hairline">
          {roots.length === 0 ? (
            <div className="px-3.5 py-3 text-[12.5px] text-ink-3">
              暂未暴露任何只读目录。
            </div>
          ) : (
            roots.map((root, idx) => (
              <div
                key={root}
                className="flex items-center justify-between gap-3 px-3.5 py-2"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span className="rounded-chip bg-green-tint px-1.5 py-0.5 text-[10.5px] font-medium text-green">
                    只读
                  </span>
                  <span data-selectable="true" className="truncate font-mono text-[12px] text-ink">
                    {root}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => void handleRemoveRoot(idx)}
                  aria-label={`移除 ${root}`}
                  className="rounded-control p-1 text-ink-3 hover:bg-hover hover:text-red"
                >
                  <Trash2 className="size-3.5" />
                </button>
              </div>
            ))
          )}
        </div>

        {/* Single-line collapsible worker/quota drawer */}
        <div>
          <button
            type="button"
            onClick={() => setExpandSurfaceTech((v) => !v)}
            className="inline-flex items-center gap-1.5 text-[12px] text-ink-3 hover:text-ink-2"
          >
            <span>配额上限与 Worker 运行细节</span>
            <ChevronDown
              className={`size-3.5 transition-transform duration-200 ${
                expandSurfaceTech ? "rotate-180" : ""
              }`}
            />
          </button>
          {expandSurfaceTech && (
            <div className="mt-2.5 grid grid-cols-1 gap-2.5 rounded-control bg-inset p-3 shadow-hairline sm:grid-cols-3">
              <label className="space-y-1 text-[11.5px] text-ink-2">
                <span>最大输出字节 (max_output_bytes)</span>
                <input
                  type="number"
                  value={maxBytes}
                  onChange={(e) => setMaxBytes(e.target.value)}
                  className="h-8 w-full rounded-control bg-page px-2.5 font-mono text-[12px] text-ink shadow-hairline"
                />
              </label>
              <label className="space-y-1 text-[11.5px] text-ink-2">
                <span>超时毫秒 (timeout_ms)</span>
                <input
                  type="number"
                  value={timeoutMs}
                  onChange={(e) => setTimeoutMs(e.target.value)}
                  className="h-8 w-full rounded-control bg-page px-2.5 font-mono text-[12px] text-ink shadow-hairline"
                />
              </label>
              <div className="flex items-end justify-between gap-2">
                <span className="font-mono text-[11px] text-ink-3">
                  worker: {surfaces.worker_available ? "ready" : "missing"}
                </span>
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={() => void handleSaveQuota()}
                >
                  保存配额
                </Button>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Group 3: Controlled Compute Tasks */}
      <section className="rounded-card bg-surface p-4 shadow-card space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="flex size-8 items-center justify-center rounded-control bg-inset text-ink-2 shadow-hairline">
              <Cpu className="size-4" />
            </span>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-[14px] font-semibold text-ink">受控算力任务</h2>
                <span className="rounded-chip bg-orange-tint px-2 py-0.5 text-[11px] font-medium text-orange">
                  需审批
                </span>
              </div>
              <p className="text-[12px] text-ink-2">
                来自本机白名单 <code className="font-mono">compute-surface.json</code> 的已脱敏任务模板。
              </p>
            </div>
          </div>
          <span className="rounded-chip bg-inset px-2 py-0.5 text-[11.5px] text-ink-2">
            {compute.active_on_node ? "已挂载" : compute.configured ? "已注册" : "未配置"}
          </span>
        </div>

        <div className="divide-y divide-line-soft rounded-control bg-inset shadow-hairline">
          {compute.jobs.length === 0 ? (
            <div className="px-3.5 py-4 text-[12.5px] text-ink-3">
              暂未注册本地算力任务模板。
            </div>
          ) : (
            compute.jobs.map((job) => {
              const isOpen = expandedComputeId === job.id;
              const isReadOnly = job.approval_policy === "read_only_controlled";
              return (
                <div key={job.id} className="px-3.5 py-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="text-[13px] font-medium text-ink truncate">
                        {job.id}
                      </span>
                      <span
                        className={`rounded-chip px-1.5 py-0.5 text-[10.5px] font-medium ${
                          isReadOnly
                            ? "bg-green-tint text-green"
                            : "bg-orange-tint text-orange"
                        }`}
                      >
                        {isReadOnly ? "只读受控" : "需审批"}
                      </span>
                      <span className="hidden text-[12px] text-ink-3 truncate sm:inline">
                        {job.device_label || job.device}
                      </span>
                    </div>

                    <button
                      type="button"
                      onClick={() => setExpandedComputeId(isOpen ? null : job.id)}
                      className="inline-flex items-center gap-1 rounded-control px-2 py-1 text-[12px] text-ink-3 hover:bg-hover hover:text-ink-2"
                    >
                      <span>{isOpen ? "收起" : "Schema 与配额"}</span>
                      <ChevronDown
                        className={`size-3.5 transition-transform duration-200 ${
                          isOpen ? "rotate-180" : ""
                        }`}
                      />
                    </button>
                  </div>

                  {isOpen && (
                    <div className="mt-2.5 rounded-control bg-page p-2.5 font-mono text-[11.5px] text-ink-2 shadow-hairline space-y-1">
                      <div>
                        <span className="text-ink-3">配额：</span>
                        timeout={job.timeout_ms}ms · max_output={job.max_output_bytes}B · ready=
                        {String(job.ready)}
                      </div>
                      <div>
                        <span className="text-ink-3">参数白名单：</span>
                        {job.params?.length
                          ? job.params
                              .map((p) => `${p.name}:${p.param_type}${p.required ? "*" : ""}`)
                              .join(", ")
                          : "-"}
                      </div>
                      {job.description && (
                        <div className="font-sans text-[12px] text-ink-2 pt-0.5">
                          {job.description}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </section>
    </div>
  );
}
