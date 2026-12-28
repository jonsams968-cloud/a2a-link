<script lang="ts">
  import { onMount } from "svelte";
  import Sidebar from "./components/Sidebar.svelte";
  import Topbar from "./components/Topbar.svelte";
  import ApprovalsWorkspace from "./components/ApprovalsWorkspace.svelte";
  import AuditWorkspace from "./components/AuditWorkspace.svelte";
  import DevicesWorkspace from "./components/DevicesWorkspace.svelte";
  import CapabilitiesWorkspace from "./components/CapabilitiesWorkspace.svelte";
  import SettingsWorkspace from "./components/SettingsWorkspace.svelte";
  import OnboardingView from "./components/OnboardingView.svelte";
  import CommandPalette from "./components/CommandPalette.svelte";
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
    getBootstrapStatus,
    getMinimizeToTray,
    isTauriRuntime,
    notifyNativeApproval,
    probeLocalNode,
    resumeNode,
    revokePairing,
    revokePeer,
    selectAgents,
    setAutostartEnabled,
    setMinimizeToTray,
    setupAndStartNode,
    stopManagedNode,
    subscribeDesktopEvents,
    syncTrayState,
    syncWindowTheme,
    unlockAndStartNode,
    updateSurfaces,
  } from "./lib/api";
  import { createDemoApproval, createInitialDemoStore, type DemoStore } from "./lib/demoData";
  import { formatNodeDisplayName } from "./lib/humanize";
  import { getMessages } from "./lib/i18n";
  import type {
    AgentsResponse,
    AppLocale,
    AppMode,
    AppTheme,
    AuditEventRow,
    AuditResponse,
    BootstrapStatus,
    ComputeResponse,
    ControlApiDiscovery,
    NavSection,
    NodeStatusResponse,
    PairingRecord,
    PendingApproval,
    SseConnectionState,
    StartupMode,
    SurfacesResponse,
    TrustedPeer,
  } from "./types/a2a";

  let section = $state<NavSection>("approvals");
  let sidebarCollapsed = $state(false);
  let theme = $state<AppTheme>("light");
  let locale = $state<AppLocale>("zh-CN");
  let mode = $state<AppMode>("demo");
  let sseState = $state<SseConnectionState>("offline");
  let commandOpen = $state(false);
  let pairModalOpen = $state(false);
  let busyKill = $state(false);
  let toast = $state<{ text: string; isError: boolean } | null>(null);

  let nodeUrl = $state<string | undefined>(undefined);
  let discovery = $state<ControlApiDiscovery | undefined>(undefined);
  let bootstrap = $state<BootstrapStatus | null>(null);
  let bootstrapLoaded = $state(!isTauriRuntime());
  let demoBypassed = $state(false);
  let autostart = $state(false);
  let minimizeToTray = $state(true);

  let demoStore = $state<DemoStore>(createInitialDemoStore());
  let liveStatus = $state<NodeStatusResponse | null>(null);
  let liveApprovals = $state<PendingApproval[]>([]);
  let livePeers = $state<TrustedPeer[]>([]);
  let livePairings = $state<PairingRecord[]>([]);
  let liveAgents = $state<AgentsResponse | null>(null);
  let liveSurfaces = $state<SurfacesResponse | null>(null);
  let liveCompute = $state<ComputeResponse | null>(null);
  let liveAudit = $state<AuditResponse | null>(null);
  let approvalSyncedAtMs = $state(Date.now());

  let demoSeq = 3;
  let toastTimer: number | null = null;

  let m = $derived(getMessages(locale));
  let showOnboarding = $derived(
    isTauriRuntime() &&
      bootstrap !== null &&
      bootstrap.stage !== "live" &&
      !demoBypassed &&
      mode !== "live",
  );
  let activeStatus = $derived(mode === "live" && liveStatus ? liveStatus : demoStore.status);
  let activeApprovals = $derived(mode === "live" ? liveApprovals : demoStore.approvals);
  let activePeers = $derived(mode === "live" ? livePeers : demoStore.peers);
  let activePairings = $derived(mode === "live" ? livePairings : demoStore.pairings);
  let activeAgents = $derived(mode === "live" && liveAgents ? liveAgents : demoStore.agents);
  let activeSurfaces = $derived(mode === "live" && liveSurfaces ? liveSurfaces : demoStore.surfaces);
  let activeCompute = $derived(mode === "live" && liveCompute ? liveCompute : demoStore.compute);
  let activeAudit = $derived(mode === "live" && liveAudit ? liveAudit : demoStore.audit);

  let nodeLabel = $derived(
    formatNodeDisplayName(activeStatus.node.org_id, activeStatus.node.principal_id, locale),
  );

  function showToast(text: string, isError = false) {
    toast = { text, isError };
    if (toastTimer !== null) window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => {
      toast = null;
    }, 3400);
  }

  function applyTheme(next: AppTheme) {
    theme = next;
  }

  function applyLocale(next: AppLocale) {
    locale = next;
  }

  $effect(() => {
    document.documentElement.dataset.theme = theme;
    void syncWindowTheme(theme);
  });

  $effect(() => {
    document.documentElement.lang = locale;
  });

  $effect(() => {
    void syncTrayState(mode, activeApprovals.length, activeStatus.kill_switch.active);
  });

  function appendDemoAudit(
    store: DemoStore,
    eventName: string,
    actorOrg: string,
    taskState?: "succeeded" | "failed",
    errorCode?: string,
  ): AuditResponse {
    const nextSeq = (store.audit.events[0]?.sequence ?? 100) + 1;
    const newRow: AuditEventRow = {
      sequence: nextSeq,
      isNew: true,
      event: {
        event_name: eventName,
        occurred_at: new Date().toISOString(),
        actor: {
          org_id: actorOrg,
          principal_id: actorOrg.replace(/^org:/, ""),
          harness_id: "a2a-desktop",
        },
        task_id: `task_${nextSeq}`,
        trace_id: `tr_${nextSeq.toString(16)}`,
        event_hash: `sha256:sample_${nextSeq.toString(16)}9a4e1c`,
      },
      receipt: taskState ? { task_state: taskState, error_code: errorCode } : undefined,
    };
    return {
      verified: true,
      total_events: store.audit.total_events + 1,
      last_event_hash: newRow.event.event_hash,
      events: [newRow, ...store.audit.events].slice(0, 200),
    };
  }

  function engageDemoKill() {
    demoStore = {
      ...demoStore,
      status: {
        ...demoStore.status,
        relay: { ...demoStore.status.relay, state: "paused" },
        kill_switch: { active: true, updated_at: new Date().toISOString() },
        sessions: { active_server_sessions: 0 },
      },
      audit: appendDemoAudit(demoStore, "control.kill_switch_engaged", demoStore.status.node.org_id),
    };
  }

  function resumeDemoNode() {
    demoStore = {
      ...demoStore,
      status: {
        ...demoStore.status,
        relay: { ...demoStore.status.relay, state: "connected" },
        kill_switch: { active: false, updated_at: new Date().toISOString() },
        sessions: { active_server_sessions: 1 },
      },
      audit: appendDemoAudit(demoStore, "control.kill_switch_resumed", demoStore.status.node.org_id),
    };
  }

  async function refreshLive() {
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
    liveStatus = st;
    liveApprovals = appResp.pending || [];
    approvalSyncedAtMs = Date.now();
    livePeers = peersResp.peers || [];
    livePairings = pairResp.pairings || [];
    liveAgents = agentsResp;
    liveSurfaces = surfResp;
    liveCompute = compResp;
    liveAudit = auditResp;
  }

  async function refreshBootstrap() {
    bootstrap = await getBootstrapStatus().catch(() => null);
  }

  async function runProbe(explicit = false): Promise<boolean> {
    try {
      const res = await probeLocalNode();
      discovery = res.discovery;
      nodeUrl = res.url;
      if (res.connected && res.status) {
        mode = "live";
        demoBypassed = false;
        liveStatus = res.status;
        await refreshLive();
        await refreshBootstrap();
        showToast(m.toastConnected);
        return true;
      }
      mode = "demo";
      sseState = "offline";
      await refreshBootstrap();
      if (explicit) {
        showToast(m.toastProbeFailed, true);
      }
      return false;
    } catch (err) {
      mode = "demo";
      sseState = "offline";
      await refreshBootstrap();
      if (explicit) {
        showToast(err instanceof Error ? err.message : m.toastProbeFailed, true);
      }
      return false;
    }
  }

  onMount(() => {
    void runProbe(false).finally(() => {
      bootstrapLoaded = true;
    });
    void getAutostartEnabled().then((v) => (autostart = v));
    void getMinimizeToTray().then((v) => (minimizeToTray = v));

    let unlisten: (() => void) | undefined;
    void subscribeDesktopEvents({
      onSseStatus: (s) => {
        if (s === "connected" || s === "reconnecting" || s === "unauthorized") {
          sseState = s;
          if (s === "unauthorized") {
            showToast(m.toastTokenExpired, true);
          }
        }
      },
      onSseAudit: (row) => {
        if (!liveAudit) return;
        if (liveAudit.events.some((e) => e.sequence === row.sequence)) return;
        const oldestSeq =
          liveAudit.events.length >= 200
            ? liveAudit.events[liveAudit.events.length - 1]?.sequence ?? 0
            : 0;
        if (liveAudit.events.length >= 200 && row.sequence <= oldestSeq) return;
        const merged = [{ ...row, isNew: true }, ...liveAudit.events]
          .sort((a, b) => b.sequence - a.sequence)
          .slice(0, 200);
        liveAudit = {
          ...liveAudit,
          verified: true,
          total_events: Math.max(liveAudit.total_events + 1, merged[0]?.sequence ?? liveAudit.total_events),
          events: merged,
        };
      },
      onSseApproval: (pending) => {
        liveApprovals = pending;
        approvalSyncedAtMs = Date.now();
      },
      onSseError: (payload) => {
        if (liveAudit) liveAudit = { ...liveAudit, verified: false };
        showToast(payload.error ? `${m.toastAuditBroken}: ${payload.error}` : m.toastAuditBroken, true);
      },
      onTrayToggleKill: (targetActive) => {
        if (mode === "demo") {
          if (targetActive) {
            engageDemoKill();
            showToast(m.toastKillEngaged);
          } else {
            resumeDemoNode();
            showToast(m.toastKillResumed);
          }
        }
      },
      onWindowFocused: () => {
        if (activeApprovals.length > 0) section = "approvals";
      },
      onRefreshRequested: () => {
        if (mode === "live") {
          void refreshLive().catch((err) => {
            showToast(err instanceof Error ? err.message : "Refresh failed", true);
          });
        }
      },
    }).then((fn) => {
      unlisten = fn;
    });

    return () => {
      unlisten?.();
      if (toastTimer !== null) window.clearTimeout(toastTimer);
    };
  });

  function onGlobalKeydown(e: KeyboardEvent) {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      commandOpen = !commandOpen;
    }
  }

  async function handleSwitchMode(nextMode: AppMode) {
    if (nextMode === "demo") {
      try {
        await disconnectNode();
        mode = "demo";
        demoBypassed = true;
        sseState = "offline";
        await refreshBootstrap();
        showToast(m.toastDemoSwitched);
      } catch (err) {
        showToast(err instanceof Error ? err.message : "Failed", true);
      }
    } else {
      const ok = await runProbe(true);
      if (!ok && isTauriRuntime() && bootstrap && bootstrap.stage !== "live") {
        demoBypassed = false;
      }
    }
  }

  async function handleConnectManual(url: string, token: string) {
    const res = await connectManual(url, token);
    if (res.connected && res.status) {
      mode = "live";
      demoBypassed = false;
      nodeUrl = res.url;
      liveStatus = res.status;
      await refreshLive();
      await refreshBootstrap();
      showToast(m.toastConnected);
    }
  }

  async function handleSetupAndStart(params: {
    org: string;
    principal: string;
    mode: StartupMode;
    relayUrl?: string;
    allowInsecureLoopback: boolean;
    passphrase: string;
  }) {
    try {
      const res = await setupAndStartNode(params);
      if (res.connected && res.status) {
        mode = "live";
        demoBypassed = false;
        nodeUrl = res.url;
        discovery = res.discovery;
        liveStatus = res.status;
        await refreshLive();
        await refreshBootstrap();
        if (params.mode === "cross_device") {
          section = "devices";
        }
        showToast(m.toastConnected);
      }
    } catch (err) {
      await refreshBootstrap();
      throw err;
    }
  }

  async function handleUnlockAndStart(
    passphrase: string,
    relayUrl?: string,
    allowLoopback?: boolean,
  ) {
    try {
      const res = await unlockAndStartNode({
        passphrase,
        relayUrl,
        allowInsecureLoopback: allowLoopback,
      });
      if (res.connected && res.status) {
        mode = "live";
        demoBypassed = false;
        nodeUrl = res.url;
        discovery = res.discovery;
        liveStatus = res.status;
        await refreshLive();
        await refreshBootstrap();
        showToast(m.toastConnected);
      }
    } catch (err) {
      await refreshBootstrap();
      if (mode === "live" && !bootstrap?.managed_running) {
        const probe = await probeLocalNode().catch(() => null);
        if (!probe?.connected) {
          mode = "demo";
          sseState = "offline";
          nodeUrl = undefined;
          discovery = undefined;
        }
      }
      throw err;
    }
  }

  async function handleStopManagedNode() {
    try {
      await stopManagedNode();
      mode = "demo";
      demoBypassed = true;
      sseState = "offline";
      nodeUrl = undefined;
      discovery = undefined;
      await refreshBootstrap();
      showToast(m.toastDemoSwitched);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleCopyText(text: string): Promise<boolean> {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      showToast(m.toastClipboardError, true);
      return false;
    }
  }

  async function handleDecideApproval(approvalId: string, decision: "allow_once" | "deny") {
    if (mode === "live") {
      await decideApproval(
        approvalId,
        decision,
        decision === "deny" ? "rejected in desktop console" : undefined,
      );
      showToast(decision === "allow_once" ? m.toastApproved : m.toastDenied);
      await refreshLive();
      return;
    }
    const target = demoStore.approvals.find((a) => a.approval_id === approvalId);
    const remaining = demoStore.approvals.filter((a) => a.approval_id !== approvalId);
    const evName = decision === "allow_once" ? "approval.ticket_issued" : "approval.denied";
    demoStore = {
      ...demoStore,
      approvals: remaining,
      audit: appendDemoAudit(
        demoStore,
        evName,
        target?.caller_org_id || "org:macbook-studio",
        decision === "allow_once" ? "succeeded" : "failed",
        decision === "deny" ? "USER_DENIED" : undefined,
      ),
      status: {
        ...demoStore.status,
        counts: { ...demoStore.status.counts, pending_approvals: remaining.length },
      },
    };
    showToast(decision === "allow_once" ? m.toastApproved : m.toastDenied);
  }

  function handleDismissExpired(approvalId: string) {
    if (mode === "live") {
      liveApprovals = liveApprovals.filter((a) => a.approval_id !== approvalId);
      return;
    }
    const remaining = demoStore.approvals.filter((a) => a.approval_id !== approvalId);
    demoStore = {
      ...demoStore,
      approvals: remaining,
      status: {
        ...demoStore.status,
        counts: { ...demoStore.status.counts, pending_approvals: remaining.length },
      },
    };
  }

  function handleSimulateApproval() {
    const nextItem = createDemoApproval(demoSeq++);
    demoStore = {
      ...demoStore,
      approvals: [nextItem, ...demoStore.approvals],
      audit: appendDemoAudit(demoStore, "approval.requested", nextItem.caller_org_id),
      status: {
        ...demoStore.status,
        counts: { ...demoStore.status.counts, pending_approvals: demoStore.approvals.length + 1 },
      },
    };
    approvalSyncedAtMs = Date.now();
    section = "approvals";
    void notifyNativeApproval(nextItem.approval_id, "A2A-Link", nextItem.job_id || nextItem.operation);
    showToast(m.toastSimulated);
  }

  async function handleToggleKill() {
    busyKill = true;
    try {
      const active = activeStatus.kill_switch.active;
      if (active) {
        if (mode === "live") {
          await resumeNode();
          await refreshLive();
        } else {
          resumeDemoNode();
        }
        showToast(m.toastKillResumed);
      } else {
        if (mode === "live") {
          await engageKillSwitch("triggered in desktop console");
          await refreshLive();
        } else {
          engageDemoKill();
        }
        showToast(m.toastKillEngaged);
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    } finally {
      busyKill = false;
    }
  }

  async function handleRevokePeer(orgId: string) {
    try {
      if (mode === "live") {
        await revokePeer(orgId);
        await refreshLive();
      } else {
        const nextPeers = demoStore.peers.filter((p) => p.org_id !== orgId);
        demoStore = {
          ...demoStore,
          peers: nextPeers,
          audit: appendDemoAudit(demoStore, "peer.revoked", orgId),
          status: { ...demoStore.status, counts: { ...demoStore.status.counts, peers: nextPeers.length } },
        };
      }
      showToast(m.toastPeerRevoked);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleCreatePairing(ttl: string, allowLoopback: boolean) {
    if (mode === "live") {
      const res = await createPairing(ttl, allowLoopback);
      await refreshLive();
      return res;
    }
    const id = `pair_${Math.random().toString(36).slice(2, 8)}`;
    const code = `a2a-pair-v1.sample.${id}.${ttl}.ed25519sig`;
    const expiresAt = new Date(Date.now() + 5 * 60_000).toISOString();
    demoStore = {
      ...demoStore,
      pairings: [{ pairing_id: id, kind: "offer", status: "pending", expires_at: expiresAt }, ...demoStore.pairings],
      audit: appendDemoAudit(demoStore, "peer.pairing.created", demoStore.status.node.org_id),
    };
    return { pairing_id: id, code, expires_at: expiresAt };
  }

  async function handleAcceptPairing(code: string, allowLoopback: boolean) {
    if (mode === "live") {
      const res = await acceptPairing(code, allowLoopback);
      await refreshLive();
      return res;
    }
    const newOrg = `org:peer-${Math.random().toString(36).slice(2, 6)}`;
    const nextPeers: TrustedPeer[] = [
      {
        org_id: newOrg,
        principal_id: newOrg.replace(/^org:/, ""),
        harness_id: "a2a-node",
        instance_id: "inst-new-01",
        org_key_id: "ed25519:5c2a19",
        key_fingerprint: "SHA256:9a4e7c10f2b83d6e1a5c9b04",
        online: true,
        surface_descriptor: { mode: "read_only" },
      },
      ...demoStore.peers,
    ];
    demoStore = {
      ...demoStore,
      peers: nextPeers,
      audit: appendDemoAudit(demoStore, "peer.paired", newOrg),
      status: { ...demoStore.status, counts: { ...demoStore.status.counts, peers: nextPeers.length } },
    };
    return { peer_org_id: newOrg, kind: "offer", ack_code: `a2a-pair-ack-v1.sample.${newOrg}` };
  }

  async function handleRevokePairing(pairingId: string) {
    try {
      if (mode === "live") {
        await revokePairing(pairingId);
        await refreshLive();
      } else {
        demoStore = {
          ...demoStore,
          pairings: demoStore.pairings.filter((p) => p.pairing_id !== pairingId),
        };
      }
      showToast(m.toastPairingVoided);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleSaveAgents(selectedIds: string[], defaultAgent: string, workdir: string) {
    try {
      if (mode === "live") {
        await selectAgents({
          selected_agents: selectedIds,
          default_agent: defaultAgent || undefined,
          allowed_workdir: workdir || undefined,
        });
        await refreshLive();
      } else {
        demoStore = {
          ...demoStore,
          agents: {
            ...demoStore.agents,
            allowed_workdir: workdir,
            default_agent: defaultAgent,
            agents: demoStore.agents.agents.map((a) => ({
              ...a,
              selected: selectedIds.includes(a.id),
              default: a.id === defaultAgent,
            })),
          },
          audit: appendDemoAudit(demoStore, "control.agents_updated", demoStore.status.node.org_id),
        };
      }
      showToast(m.toastAgentsSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
      throw err;
    }
  }

  async function handleSaveSurfaces(roots: string[], maxOutputBytes?: number, timeoutMs?: number) {
    try {
      if (mode === "live") {
        await updateSurfaces({
          surface_roots: roots,
          max_output_bytes: maxOutputBytes,
          timeout_ms: timeoutMs,
        });
        await refreshLive();
      } else {
        demoStore = {
          ...demoStore,
          surfaces: {
            ...demoStore.surfaces,
            surface_roots: roots,
            max_output_bytes: maxOutputBytes ?? demoStore.surfaces.max_output_bytes,
            timeout_ms: timeoutMs ?? demoStore.surfaces.timeout_ms,
          },
          audit: appendDemoAudit(demoStore, "control.surfaces_updated", demoStore.status.node.org_id),
        };
      }
      showToast(m.toastFoldersSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
      throw err;
    }
  }

  async function handleReloadAudit() {
    if (mode === "live") {
      try {
        liveAudit = await fetchAudit(200);
        showToast(liveAudit.verified ? m.toastAuditReverified : m.toastAuditBroken, !liveAudit.verified);
      } catch (err) {
        showToast(err instanceof Error ? err.message : m.toastAuditBroken, true);
      }
    } else {
      showToast(m.toastAuditReverified);
    }
  }

  async function handleToggleMinimizeToTray(next: boolean) {
    try {
      await setMinimizeToTray(next);
      minimizeToTray = next;
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleToggleAutostart(next: boolean) {
    try {
      await setAutostartEnabled(next);
      autostart = next;
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }
</script>

<svelte:window onkeydown={onGlobalKeydown} />

{#if isTauriRuntime() && !bootstrapLoaded}
  <div class="boot-blank"></div>
{:else if showOnboarding && bootstrap}
  <OnboardingView
    {bootstrap}
    {theme}
    {locale}
    {m}
    onTryDemo={() => (demoBypassed = true)}
    onToggleTheme={() => applyTheme(theme === "light" ? "dark" : "light")}
    onToggleLocale={() => applyLocale(locale === "zh-CN" ? "en" : "zh-CN")}
    onSetupAndStart={handleSetupAndStart}
    onUnlockAndStart={(secret) => handleUnlockAndStart(secret)}
  />
{:else}
<div class={["app-shell", sidebarCollapsed && "collapsed"]}>
  <Sidebar
    active={section}
    collapsed={sidebarCollapsed}
    pendingCount={activeApprovals.length}
    auditCount={activeAudit.total_events}
    peerCount={activePeers.length}
    killActive={activeStatus.kill_switch.active}
    {mode}
    {theme}
    {locale}
    {nodeLabel}
    {m}
    onSelect={(s) => (section = s)}
    onToggleCollapse={() => (sidebarCollapsed = !sidebarCollapsed)}
    onToggleTheme={() => applyTheme(theme === "light" ? "dark" : "light")}
    onToggleLocale={() => applyLocale(locale === "zh-CN" ? "en" : "zh-CN")}
  />

  <Topbar
    {section}
    {nodeLabel}
    {mode}
    {sseState}
    killActive={activeStatus.kill_switch.active}
    {busyKill}
    {m}
    onSwitchMode={(next) => void handleSwitchMode(next)}
    onSimulate={handleSimulateApproval}
    onOpenCommand={() => (commandOpen = true)}
    onRefresh={() => {
      if (mode === "live") {
        void refreshLive().catch((err) => {
          showToast(err instanceof Error ? err.message : "Refresh failed", true);
        });
      } else {
        void runProbe(true);
      }
    }}
    onToggleKill={() => void handleToggleKill()}
  />

  <main class="stage">
    {#if section === "approvals"}
      <ApprovalsWorkspace
        status={activeStatus}
        approvals={activeApprovals}
        {approvalSyncedAtMs}
        recentAudit={activeAudit.events}
        {mode}
        {locale}
        {busyKill}
        shortcutsDisabled={commandOpen || pairModalOpen}
        {m}
        onDecide={handleDecideApproval}
        onDismissExpired={handleDismissExpired}
        onSimulate={handleSimulateApproval}
        onResumeNode={handleToggleKill}
        onOpenAudit={() => (section = "audit")}
      />
    {:else if section === "audit"}
      <AuditWorkspace
        audit={activeAudit}
        {locale}
        {m}
        onReload={handleReloadAudit}
      />
    {:else if section === "devices"}
      <DevicesWorkspace
        peers={activePeers}
        pairings={activePairings}
        {pairModalOpen}
        {locale}
        {m}
        onOpenPairModal={() => (pairModalOpen = true)}
        onClosePairModal={() => (pairModalOpen = false)}
        onRevokePeer={handleRevokePeer}
        onCreatePairing={handleCreatePairing}
        onAcceptPairing={handleAcceptPairing}
        onRevokePairing={handleRevokePairing}
      />
    {:else if section === "capabilities"}
      <CapabilitiesWorkspace
        agents={activeAgents}
        surfaces={activeSurfaces}
        compute={activeCompute}
        {m}
        onSaveAgents={handleSaveAgents}
        onSaveSurfaces={handleSaveSurfaces}
      />
    {:else if section === "settings"}
      <SettingsWorkspace
        status={activeStatus}
        {mode}
        {theme}
        {locale}
        {nodeUrl}
        {discovery}
        {bootstrap}
        {autostart}
        {minimizeToTray}
        {m}
        onSwitchMode={handleSwitchMode}
        onConnectManual={handleConnectManual}
        onStopManagedNode={handleStopManagedNode}
        onUnlockOrRestartNode={handleUnlockAndStart}
        onCopyText={handleCopyText}
        onSetTheme={applyTheme}
        onSetLocale={applyLocale}
        onToggleMinimizeToTray={handleToggleMinimizeToTray}
        onToggleAutostart={handleToggleAutostart}
      />
    {/if}
  </main>
</div>

<CommandPalette
  open={commandOpen}
  {mode}
  killActive={activeStatus.kill_switch.active}
  {m}
  onClose={() => (commandOpen = false)}
  onNavigate={(s) => (section = s)}
  onOpenPair={() => {
    section = "devices";
    pairModalOpen = true;
  }}
  onToggleKill={() => void handleToggleKill()}
  onProbeLocal={() => void runProbe(true)}
  onToggleTheme={() => applyTheme(theme === "light" ? "dark" : "light")}
  onToggleLocale={() => applyLocale(locale === "zh-CN" ? "en" : "zh-CN")}
  onSimulate={handleSimulateApproval}
/>
{/if}

{#if toast}
  <div class={["toast", toast.isError && "error"]} role="status" aria-live="polite">
    <span class={["dot", toast.isError ? "dot-danger" : "dot-ok"]}></span>
    <span>{toast.text}</span>
  </div>
{/if}

<style>
  .stage {
    grid-column: 2;
    grid-row: 2;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
  }

  .boot-blank {
    height: 100vh;
    width: 100vw;
    background: var(--bg);
  }

  .toast {
    position: fixed;
    right: 18px;
    bottom: 18px;
    z-index: 70;
    display: inline-flex;
    align-items: center;
    gap: 8px;
    padding: 9px 14px;
    border-radius: var(--radius-md);
    background: var(--surface);
    color: var(--ink);
    font-size: 12.5px;
    box-shadow: var(--shadow-modal);
  }

  .toast.error {
    color: var(--accent);
  }
</style>
