import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { MotionConfig } from "motion/react";
import { FlaskConical, RefreshCw, Sparkles, X } from "lucide-react";
import {
  acceptPairing,
  connectManual,
  createPairing,
  decideApproval,
  disconnectNode,
  engageKillSwitch,
  fetchAgents,
  fetchApprovals,
  fetchAudit,
  fetchCompute,
  fetchPairings,
  fetchPeers,
  fetchStatus,
  fetchSurfaces,
  getAutostartEnabled,
  getMinimizeToTray,
  notifyNativeApproval,
  probeLocalNode,
  resumeNode,
  revokePairing,
  revokePeer,
  selectAgents,
  setAutostartEnabled,
  setMinimizeToTray,
  subscribeDesktopEvents,
  syncTrayState,
  updateSurfaces,
} from "./lib/api";
import { createDemoApproval, createInitialDemoStore, type DemoStore } from "./lib/demoData";
import type {
  AgentsResponse,
  AppMode,
  AppTheme,
  AuditEventRow,
  AuditResponse,
  AuditSettingsTab,
  ComputeResponse,
  ControlApiDiscovery,
  NavSection,
  NodeStatusResponse,
  PairingRecord,
  PendingApproval,
  SseConnectionState,
  SurfacesResponse,
  TrustedPeer,
} from "./types/a2a";
import { SidebarNav } from "./components/primitives/SidebarNav";
import { CommandPalette } from "./components/primitives/CommandPalette";
import { LivePulseDot } from "./components/primitives/ThinkingLoader";
import { ApprovalsView } from "./components/views/ApprovalsView";
import { DevicesView } from "./components/views/DevicesView";
import { CapabilitiesView } from "./components/views/CapabilitiesView";
import { AuditSettingsView } from "./components/views/AuditSettingsView";

export function App() {
  const [section, setSection] = useState<NavSection>("approvals");
  const [auditTab, setAuditTab] = useState<AuditSettingsTab>("trace");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [theme, setTheme] = useState<AppTheme>("dark");
  const [mode, setMode] = useState<AppMode>("demo");
  const [sseState, setSseState] = useState<SseConnectionState>("offline");
  const [demoBannerVisible, setDemoBannerVisible] = useState(true);
  const [commandOpen, setCommandOpen] = useState(false);
  const [pairModalOpen, setPairModalOpen] = useState(false);
  const [toast, setToast] = useState<{ text: string; isError: boolean } | null>(null);
  const [busyKill, setBusyKill] = useState(false);

  const [nodeUrl, setNodeUrl] = useState<string | undefined>(undefined);
  const [discovery, setDiscovery] = useState<ControlApiDiscovery | undefined>(undefined);
  const [autostart, setAutostart] = useState(false);
  const [minimizeTray, setMinimizeTray] = useState(true);

  const [demoStore, setDemoStore] = useState<DemoStore>(() => createInitialDemoStore());
  const [liveStatus, setLiveStatus] = useState<NodeStatusResponse | null>(null);
  const [liveApprovals, setLiveApprovals] = useState<PendingApproval[]>([]);
  const [livePeers, setLivePeers] = useState<TrustedPeer[]>([]);
  const [livePairings, setLivePairings] = useState<PairingRecord[]>([]);
  const [liveAgents, setLiveAgents] = useState<AgentsResponse | null>(null);
  const [liveSurfaces, setLiveSurfaces] = useState<SurfacesResponse | null>(null);
  const [liveCompute, setLiveCompute] = useState<ComputeResponse | null>(null);
  const [liveAudit, setLiveAudit] = useState<AuditResponse | null>(null);
  const [approvalSyncedAtMs, setApprovalSyncedAtMs] = useState<number>(() => Date.now());

  const demoSeqRef = useRef(2);
  const toastTimerRef = useRef<number | null>(null);
  const modeRef = useRef<AppMode>(mode);
  modeRef.current = mode;

  const showToast = useCallback((text: string, isError = false) => {
    setToast({ text, isError });
    if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    toastTimerRef.current = window.setTimeout(() => setToast(null), 3600);
  }, []);

  // Sync initial theme class on mount
  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  // Theme application with Beautiful UI single-repaint freeze
  const toggleTheme = useCallback(() => {
    const root = document.documentElement;
    root.classList.add("theme-switching");
    setTheme((prev) => {
      const next: AppTheme = prev === "dark" ? "light" : "dark";
      root.classList.toggle("dark", next === "dark");
      return next;
    });
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        root.classList.remove("theme-switching");
      });
    });
  }, []);

  const refreshLive = useCallback(async () => {
    const [st, appResp, peersResp, pairResp, agentsResp, surfResp, compResp, auditResp] =
      await Promise.all([
        fetchStatus(),
        fetchApprovals(),
        fetchPeers(),
        fetchPairings(),
        fetchAgents(),
        fetchSurfaces(),
        fetchCompute(),
        fetchAudit(200),
      ]);
    setLiveStatus(st);
    setLiveApprovals(appResp.pending || []);
    setApprovalSyncedAtMs(Date.now());
    setLivePeers(peersResp.peers || []);
    setLivePairings(pairResp.pairings || []);
    setLiveAgents(agentsResp);
    setLiveSurfaces(surfResp);
    setLiveCompute(compResp);
    setLiveAudit(auditResp);
  }, []);

  const runProbe = useCallback(
    async (explicitUserAction = false) => {
      try {
        const res = await probeLocalNode();
        setDiscovery(res.discovery);
        setNodeUrl(res.url);
        if (res.connected && res.status) {
          setMode("live");
          setLiveStatus(res.status);
          await refreshLive();
          showToast("已连接本机 a2a-node 控制面");
          return true;
        }
        setMode("demo");
        setSseState("offline");
        if (explicitUserAction) {
          showToast(
            res.error
              ? `未检测到运行中的本机 a2a-node（${res.error}），保持离线演示模式`
              : "未检测到运行中的本机 a2a-node，保持离线演示模式",
            true,
          );
        }
        return false;
      } catch (err) {
        setMode("demo");
        setSseState("offline");
        if (explicitUserAction) {
          showToast(err instanceof Error ? err.message : "探测本机节点失败", true);
        }
        return false;
      }
    },
    [refreshLive, showToast],
  );

  const appendDemoAudit = useCallback(
    (
      store: DemoStore,
      eventName: string,
      actorOrg: string,
      taskState?: "succeeded" | "failed",
      errorCode?: string,
    ): AuditResponse => {
      const nextSeq = (store.audit.events[0]?.sequence ?? 100) + 1;
      const newRow: AuditEventRow = {
        sequence: nextSeq,
        isNew: true,
        event: {
          event_name: eventName,
          occurred_at: new Date().toISOString(),
          actor: { org_id: actorOrg, principal_id: "dick", harness_id: "a2a-desktop" },
          task_id: `task_${nextSeq}`,
          trace_id: `tr_${nextSeq}`,
          event_hash: `sha256:demo_${nextSeq.toString(16)}f82a9c`,
        },
        receipt: taskState ? { task_state: taskState, error_code: errorCode } : undefined,
      };
      const nextEvents = [newRow, ...store.audit.events].slice(0, 200);
      return {
        verified: true,
        total_events: store.audit.total_events + 1,
        last_event_hash: newRow.event.event_hash,
        events: nextEvents,
      };
    },
    [],
  );

  const engageDemoKill = useCallback(() => {
    setDemoStore((prev) => ({
      ...prev,
      status: {
        ...prev.status,
        relay: { ...prev.status.relay, state: "paused" },
        kill_switch: {
          active: true,
          reason: "操作员手动触发紧急急停",
          updated_at: new Date().toISOString(),
        },
        sessions: { active_server_sessions: 0 },
      },
      audit: appendDemoAudit(prev, "control.kill_switch_engaged", prev.status.node.org_id),
    }));
  }, [appendDemoAudit]);

  const resumeDemoNode = useCallback(() => {
    setDemoStore((prev) => ({
      ...prev,
      status: {
        ...prev.status,
        relay: { ...prev.status.relay, state: "connected" },
        kill_switch: { active: false, updated_at: new Date().toISOString() },
        sessions: { active_server_sessions: 1 },
      },
      audit: appendDemoAudit(prev, "control.kill_switch_resumed", prev.status.node.org_id),
    }));
  }, [appendDemoAudit]);

  const activeStatus = mode === "live" && liveStatus ? liveStatus : demoStore.status;
  const activeApprovals = mode === "live" ? liveApprovals : demoStore.approvals;
  const activePeers = mode === "live" ? livePeers : demoStore.peers;
  const activePairings = mode === "live" ? livePairings : demoStore.pairings;
  const activeAgents = mode === "live" && liveAgents ? liveAgents : demoStore.agents;
  const activeSurfaces = mode === "live" && liveSurfaces ? liveSurfaces : demoStore.surfaces;
  const activeCompute = mode === "live" && liveCompute ? liveCompute : demoStore.compute;
  const activeAudit = mode === "live" && liveAudit ? liveAudit : demoStore.audit;

  const activeApprovalsLenRef = useRef(activeApprovals.length);
  activeApprovalsLenRef.current = activeApprovals.length;

  // Initial startup probe + desktop preferences + SSE/Tray subscriptions
  useEffect(() => {
    void runProbe(false);
    void getAutostartEnabled().then(setAutostart);
    void getMinimizeToTray().then(setMinimizeTray);

    let unlisten: (() => void) | undefined;
    void subscribeDesktopEvents({
      onSseStatus: (s) => {
        if (s === "connected" || s === "reconnecting" || s === "unauthorized") {
          setSseState(s);
          if (s === "unauthorized") {
            showToast("本机节点控制令牌已失效，请重新探测或手动输入新 Token", true);
          }
        }
      },
      onSseAudit: (row: AuditEventRow) => {
        setLiveAudit((prev) => {
          if (!prev) return prev;
          if (prev.events.some((e) => e.sequence === row.sequence)) return prev;
          const oldestSeq =
            prev.events.length >= 200
              ? prev.events[prev.events.length - 1]?.sequence ?? 0
              : 0;
          if (prev.events.length >= 200 && row.sequence <= oldestSeq) {
            return prev;
          }
          const nextRow = { ...row, isNew: true };
          const merged = [nextRow, ...prev.events]
            .sort((a, b) => b.sequence - a.sequence)
            .slice(0, 200);
          return {
            ...prev,
            verified: true,
            total_events: Math.max(prev.total_events + 1, merged[0]?.sequence ?? prev.total_events),
            events: merged,
          };
        });
      },
      onSseApproval: (pending) => {
        setLiveApprovals(pending);
        setApprovalSyncedAtMs(Date.now());
      },
      onSseError: (payload) => {
        setLiveAudit((prev) => (prev ? { ...prev, verified: false } : prev));
        showToast(
          payload.error ? `审计签名链异常：${payload.error}` : "审计签名链校验失败",
          true,
        );
      },
      onTrayToggleKill: (targetActive) => {
        if (modeRef.current === "demo") {
          if (targetActive) {
            engageDemoKill();
            showToast("已通过系统托盘触发紧急急停");
          } else {
            resumeDemoNode();
            showToast("已通过系统托盘恢复节点连接");
          }
        }
      },
      onWindowFocused: () => {
        if (activeApprovalsLenRef.current > 0) {
          setSection("approvals");
        }
      },
      onRefreshRequested: () => {
        if (modeRef.current === "live") {
          void refreshLive().catch((err) => {
            showToast(err instanceof Error ? err.message : "刷新失败", true);
          });
        }
      },
    }).then((fn) => {
      unlisten = fn;
    });

    return () => {
      unlisten?.();
    };
  }, [engageDemoKill, refreshLive, resumeDemoNode, runProbe, showToast]);

  // Global Cmd/Ctrl + K command palette shortcut
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCommandOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Keep OS system tray synced with current state
  useEffect(() => {
    void syncTrayState(mode, activeApprovals.length, activeStatus.kill_switch.active);
  }, [activeApprovals.length, activeStatus.kill_switch.active, mode]);

  const handleDecideApproval = async (approvalId: string, decision: "allow_once" | "deny") => {
    if (mode === "live") {
      await decideApproval(
        approvalId,
        decision,
        decision === "deny" ? "rejected in desktop console" : undefined,
      );
      showToast(decision === "allow_once" ? "已签发单次执行票据" : "已拒绝该请求");
      // Brief receipt window so user sees the confirmed receipt state before card collapses
      await new Promise((r) => setTimeout(r, 380));
      await refreshLive();
      return;
    }

    await new Promise((r) => setTimeout(r, 120));
    showToast(decision === "allow_once" ? "演示模式：已签名放行一次" : "演示模式：已拒绝请求");
    window.setTimeout(() => {
      setDemoStore((prev) => {
        const target = prev.approvals.find((a) => a.approval_id === approvalId);
        const remaining = prev.approvals.filter((a) => a.approval_id !== approvalId);
        const evName =
          decision === "allow_once" ? "approval.ticket_issued" : "approval.denied";
        const nextAudit = appendDemoAudit(
          prev,
          evName,
          target?.caller_org_id || "org:macbook-studio",
          decision === "allow_once" ? "succeeded" : "failed",
          decision === "deny" ? "USER_DENIED" : undefined,
        );
        return {
          ...prev,
          approvals: remaining,
          audit: nextAudit,
          status: {
            ...prev.status,
            counts: { ...prev.status.counts, pending_approvals: remaining.length },
          },
        };
      });
    }, 360);
  };

  const handleEngageKill = async () => {
    setBusyKill(true);
    try {
      if (mode === "live") {
        await engageKillSwitch("triggered in desktop console");
        await refreshLive();
      } else {
        engageDemoKill();
      }
      showToast("已触发紧急急停，断开所有远端会话");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "急停失败", true);
    } finally {
      setBusyKill(false);
    }
  };

  const handleResumeNode = async () => {
    setBusyKill(true);
    try {
      if (mode === "live") {
        await resumeNode();
        await refreshLive();
      } else {
        resumeDemoNode();
      }
      showToast("节点已恢复连接");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "恢复失败", true);
    } finally {
      setBusyKill(false);
    }
  };

  const handleSimulateApproval = useCallback(() => {
    const nextItem = createDemoApproval(demoSeqRef.current++);
    setDemoStore((prev) => ({
      ...prev,
      approvals: [nextItem, ...prev.approvals],
      audit: appendDemoAudit(prev, "approval.requested", nextItem.caller_org_id),
      status: {
        ...prev.status,
        counts: { ...prev.status.counts, pending_approvals: prev.approvals.length + 1 },
      },
    }));
    setApprovalSyncedAtMs(Date.now());
    setSection("approvals");
    void notifyNativeApproval(
      nextItem.approval_id,
      "A2A-Link · 收到新的跨节点审批请求",
      `${nextItem.caller_org_id} 请求执行 ${nextItem.job_id}`,
    );
    showToast("已模拟收到一条跨节点审批请求");
  }, [appendDemoAudit, showToast]);

  const handleRevokePeer = async (orgId: string) => {
    try {
      if (mode === "live") {
        await revokePeer(orgId);
        await refreshLive();
      } else {
        setDemoStore((prev) => {
          const nextPeers = prev.peers.filter((p) => p.org_id !== orgId);
          return {
            ...prev,
            peers: nextPeers,
            audit: appendDemoAudit(prev, "peer.revoked", orgId),
            status: { ...prev.status, counts: { ...prev.status.counts, peers: nextPeers.length } },
          };
        });
      }
      showToast(`已撤销设备 ${orgId} 的信任`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "撤销设备信任失败", true);
    }
  };

  const handleCreatePairing = async (ttl: string, allowLoopback: boolean) => {
    if (mode === "live") {
      const res = await createPairing(ttl, allowLoopback);
      await refreshLive();
      return res;
    }
    const id = `pair_demo_${Math.random().toString(36).slice(2, 8)}`;
    const code = `a2a-pair-v1.demo.${id}.${ttl}.ed25519sig_preview_only`;
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    setDemoStore((prev) => ({
      ...prev,
      pairings: [
        { pairing_id: id, kind: "offer", status: "pending", expires_at: expiresAt },
        ...prev.pairings,
      ],
      audit: appendDemoAudit(prev, "peer.pairing.created", prev.status.node.org_id),
    }));
    return { pairing_id: id, code, expires_at: expiresAt };
  };

  const handleAcceptPairing = async (code: string, allowLoopback: boolean) => {
    if (mode === "live") {
      const res = await acceptPairing(code, allowLoopback);
      await refreshLive();
      return res;
    }
    const newOrg = `org:peer-${Math.random().toString(36).slice(2, 6)}`;
    setDemoStore((prev) => {
      const nextPeers: TrustedPeer[] = [
        {
          org_id: newOrg,
          principal_id: "colleague",
          harness_id: "cursor",
          instance_id: "inst-demo-new",
          org_key_id: "ed25519:demo12",
          key_fingerprint: "SHA256:demoNewPeerKey99123",
          online: true,
          surface_descriptor: { mode: "read_only" },
        },
        ...prev.peers,
      ];
      return {
        ...prev,
        peers: nextPeers,
        audit: appendDemoAudit(prev, "peer.paired", newOrg),
        status: { ...prev.status, counts: { ...prev.status.counts, peers: nextPeers.length } },
      };
    });
    return {
      peer_org_id: newOrg,
      kind: "offer",
      ack_code: `a2a-pair-ack-v1.demo.${newOrg}`,
    };
  };

  const handleRevokePairing = async (pairingId: string) => {
    try {
      if (mode === "live") {
        await revokePairing(pairingId);
        await refreshLive();
      } else {
        setDemoStore((prev) => ({
          ...prev,
          pairings: prev.pairings.filter((p) => p.pairing_id !== pairingId),
        }));
      }
      showToast(`已作废配对码 ${pairingId}`);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "作废配对码失败", true);
    }
  };

  const handleSaveAgents = async (
    selectedIds: string[],
    defaultAgent: string,
    workdir: string,
  ) => {
    try {
      if (mode === "live") {
        await selectAgents({
          selected_agents: selectedIds,
          default_agent: defaultAgent || undefined,
          allowed_workdir: workdir || undefined,
        });
        await refreshLive();
      } else {
        setDemoStore((prev) => ({
          ...prev,
          agents: {
            ...prev.agents,
            allowed_workdir: workdir,
            default_agent: defaultAgent,
            agents: prev.agents.agents.map((a) => ({
              ...a,
              selected: selectedIds.includes(a.id),
              default: a.id === defaultAgent,
            })),
          },
          audit: appendDemoAudit(prev, "control.agents_updated", prev.status.node.org_id),
        }));
      }
      showToast("已更新本机 AI Agent 暴露策略");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "保存 Agent 策略失败", true);
      throw err;
    }
  };

  const handleSaveSurfaces = async (
    roots: string[],
    maxOutputBytes?: number,
    timeoutMs?: number,
  ) => {
    try {
      if (mode === "live") {
        await updateSurfaces({
          surface_roots: roots,
          max_output_bytes: maxOutputBytes,
          timeout_ms: timeoutMs,
        });
        await refreshLive();
      } else {
        setDemoStore((prev) => ({
          ...prev,
          surfaces: {
            ...prev.surfaces,
            surface_roots: roots,
            max_output_bytes: maxOutputBytes ?? prev.surfaces.max_output_bytes,
            timeout_ms: timeoutMs ?? prev.surfaces.timeout_ms,
          },
          audit: appendDemoAudit(prev, "control.surfaces_updated", prev.status.node.org_id),
        }));
      }
      showToast("已更新只读共享目录白名单");
    } catch (err) {
      showToast(err instanceof Error ? err.message : "保存共享目录失败", true);
      throw err;
    }
  };

  const handleSwitchMode = async (nextMode: AppMode) => {
    if (nextMode === "demo") {
      try {
        await disconnectNode();
        setMode("demo");
        setSseState("offline");
        setDemoBannerVisible(true);
        showToast("已切换至离线演示模式");
      } catch (err) {
        showToast(err instanceof Error ? err.message : "断开节点失败", true);
      }
    } else {
      await runProbe(true);
    }
  };

  const handleConnectManual = async (url: string, token: string) => {
    const res = await connectManual(url, token);
    if (res.connected && res.status) {
      setMode("live");
      setNodeUrl(res.url);
      setLiveStatus(res.status);
      await refreshLive();
      showToast("已验证并连接至本机 a2a-node");
    }
  };

  const healthLabel = useMemo(() => {
    if (activeStatus.kill_switch.active) return "已急停";
    if (mode === "demo") return "演示运行中";
    if (sseState === "unauthorized") return "认证已失效";
    if (sseState === "connected") return "实时监听";
    if (sseState === "reconnecting") return "重连中";
    return "已连接";
  }, [activeStatus.kill_switch.active, mode, sseState]);

  const healthTone = useMemo(() => {
    if (activeStatus.kill_switch.active || sseState === "unauthorized") return "danger" as const;
    if (mode === "demo" || sseState === "reconnecting") return "warn" as const;
    return "ok" as const;
  }, [activeStatus.kill_switch.active, mode, sseState]);

  return (
    <MotionConfig reducedMotion="user">
      <div className="flex h-screen w-screen overflow-hidden bg-page text-ink">
        <SidebarNav
          active={section}
          collapsed={sidebarCollapsed}
          pendingCount={activeApprovals.length}
          killActive={activeStatus.kill_switch.active}
          mode={mode}
          theme={theme}
          onSelect={setSection}
          onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
          onToggleTheme={toggleTheme}
          onOpenCommandPalette={() => setCommandOpen(true)}
        />

        <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
          {/* Top window breathing bar + global connection health */}
          <header className="flex h-13 shrink-0 items-center justify-between border-b border-line bg-page/80 px-5 backdrop-blur-sm">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="truncate text-[13px] font-medium text-ink">
                {activeStatus.node.principal_id || "local"}
                <span className="mx-1.5 text-ink-3">/</span>
                <span className="text-ink-2">{activeStatus.node.org_id}</span>
              </span>
            </div>

            <div className="flex items-center gap-2.5">
              <div className="flex items-center gap-2 rounded-full bg-surface px-3 py-1 text-[12px] shadow-hairline">
                <LivePulseDot tone={healthTone} />
                <span className="font-medium text-ink-2">{healthLabel}</span>
              </div>

              <button
                type="button"
                onClick={() => {
                  if (mode === "live") {
                    void refreshLive().catch((err) => {
                      showToast(err instanceof Error ? err.message : "刷新失败", true);
                    });
                  } else {
                    void runProbe(true);
                  }
                }}
                title="刷新或重新探测本机节点"
                aria-label="刷新状态"
                className="flex size-7.5 items-center justify-center rounded-control text-ink-3 hover:bg-hover hover:text-ink"
              >
                <RefreshCw className="size-3.5" />
              </button>
            </div>
          </header>

          {/* Lightweight dismissible Offline Demo Mode banner */}
          {mode === "demo" && demoBannerVisible && (
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-accent-tint px-5 py-2 text-[12px]">
              <div className="flex items-center gap-2 text-ink">
                <FlaskConical className="size-3.5 text-accent-ink shrink-0" />
                <span>
                  <strong>离线演示模式</strong>：未检测到本机 <code className="font-mono">a2a-node</code>，可零配置直接体验完整审批、配对与审计流。
                </span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleSimulateApproval}
                  className="inline-flex items-center gap-1 rounded-full bg-surface px-2.5 py-1 text-[11.5px] font-medium text-ink shadow-btn hover:bg-hover"
                >
                  <Sparkles className="size-3 text-accent-ink" />
                  <span>模拟审批请求</span>
                </button>
                <button
                  type="button"
                  onClick={() => void runProbe(true)}
                  className="rounded-full bg-accent px-2.5 py-1 text-[11.5px] font-medium text-white hover:bg-accent-ink"
                >
                  探测本机节点
                </button>
                <button
                  type="button"
                  onClick={() => setDemoBannerVisible(false)}
                  aria-label="关闭演示提示"
                  className="rounded-control p-1 text-ink-3 hover:text-ink"
                >
                  <X className="size-3.5" />
                </button>
              </div>
            </div>
          )}

          {/* Main scrollable workspace */}
          <main className="flex-1 overflow-y-auto px-6 py-5">
            {section === "approvals" && (
              <ApprovalsView
                status={activeStatus}
                approvals={activeApprovals}
                approvalSyncedAtMs={approvalSyncedAtMs}
                recentAudit={activeAudit.events}
                busyKill={busyKill}
                shortcutsDisabled={commandOpen || pairModalOpen}
                onDecideApproval={handleDecideApproval}
                onEngageKill={handleEngageKill}
                onResumeNode={handleResumeNode}
                onOpenAudit={() => {
                  setAuditTab("trace");
                  setSection("audit");
                }}
              />
            )}

            {section === "devices" && (
              <DevicesView
                peers={activePeers}
                pairings={activePairings}
                pairModalOpen={pairModalOpen}
                onOpenPairModal={() => setPairModalOpen(true)}
                onClosePairModal={() => setPairModalOpen(false)}
                onRevokePeer={handleRevokePeer}
                onCreatePairing={handleCreatePairing}
                onAcceptPairing={handleAcceptPairing}
                onRevokePairing={handleRevokePairing}
              />
            )}

            {section === "capabilities" && (
              <CapabilitiesView
                agents={activeAgents}
                surfaces={activeSurfaces}
                compute={activeCompute}
                onSaveAgents={handleSaveAgents}
                onSaveSurfaces={handleSaveSurfaces}
              />
            )}

            {section === "audit" && (
              <AuditSettingsView
                tab={auditTab}
                onChangeTab={setAuditTab}
                audit={activeAudit}
                status={activeStatus}
                mode={mode}
                theme={theme}
                nodeUrl={nodeUrl}
                discovery={discovery}
                autostart={autostart}
                minimizeToTray={minimizeTray}
                onToggleTheme={toggleTheme}
                onToggleAutostart={async (next) => {
                  try {
                    await setAutostartEnabled(next);
                    setAutostart(next);
                    showToast(next ? "已开启开机自启" : "已关闭开机自启");
                  } catch (err) {
                    showToast(err instanceof Error ? err.message : "设置开机自启失败", true);
                  }
                }}
                onToggleMinimizeToTray={async (next) => {
                  try {
                    await setMinimizeToTray(next);
                    setMinimizeTray(next);
                    showToast(next ? "关闭窗口时将最小化至托盘" : "关闭窗口时将直接退出");
                  } catch (err) {
                    showToast(err instanceof Error ? err.message : "更新托盘设置失败", true);
                  }
                }}
                onReloadAudit={async () => {
                  try {
                    if (mode === "live") await refreshLive();
                    showToast("审计签名链已重新校验");
                  } catch (err) {
                    showToast(err instanceof Error ? err.message : "审计重验失败", true);
                  }
                }}
                onSwitchMode={handleSwitchMode}
                onConnectManual={handleConnectManual}
              />
            )}
          </main>
        </div>

        {/* Command Palette (Cmd/Ctrl + K) */}
        <CommandPalette
          open={commandOpen}
          mode={mode}
          theme={theme}
          killActive={activeStatus.kill_switch.active}
          onClose={() => setCommandOpen(false)}
          onNavigate={setSection}
          onOpenPairModal={() => {
            setSection("devices");
            setPairModalOpen(true);
          }}
          onToggleKillSwitch={() => {
            void (activeStatus.kill_switch.active ? handleResumeNode() : handleEngageKill());
          }}
          onToggleTheme={toggleTheme}
          onProbeLocal={() => void runProbe(true)}
          onSimulateApproval={mode === "demo" ? handleSimulateApproval : undefined}
        />

        {/* Floating Toast */}
        {toast && (
          <div
            role="status"
            aria-live="polite"
            className={`fixed bottom-4 right-5 z-50 rounded-card px-3.5 py-2 text-[12.5px] font-medium shadow-overlay ${
              toast.isError ? "bg-red text-white" : "bg-surface text-ink"
            }`}
          >
            {toast.text}
          </div>
        )}
      </div>
    </MotionConfig>
  );
}

export default App;
