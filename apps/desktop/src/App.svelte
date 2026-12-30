<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import logoUrl from "./assets/logo.png";
  import AccessWorkspace from "./components/AccessWorkspace.svelte";
  import AuditWorkspace from "./components/AuditWorkspace.svelte";
  import CommandPalette from "./components/CommandPalette.svelte";
  import Icon from "./components/Icon.svelte";
  import OnboardingView from "./components/OnboardingView.svelte";
  import OverviewWorkspace from "./components/OverviewWorkspace.svelte";
  import PairingModal from "./components/PairingModal.svelte";
  import SettingsSheet from "./components/SettingsSheet.svelte";
  import Tooltip from "./components/Tooltip.svelte";
  import TopNav from "./components/TopNav.svelte";
  import {
    acceptPairing,
    cancelJob,
    confirmPairing,
    connectManual,
    createPairing,
    decideApproval,
    decideKnock,
    engageKillSwitch,
    fetchAgents,
    fetchApprovals,
    fetchAudit,
    fetchCompute,
    fetchControlledAgents,
    fetchDoorbell,
    fetchJobs,
    fetchKnocks,
    fetchPairings,
    fetchPeers,
    fetchStatus,
    fetchStorageDrop,
    fetchSurfaces,
    fetchTransfer,
    getAutostartEnabled,
    getBootstrapStatus,
    getMinimizeToTray,
    isTauriRuntime,
    lookupPairing,
    pollPairing,
    probeLocalNode,
    respondPairing,
    resumeNode,
    revokePairing,
    revokePeer,
    selectAgents,
    setAutostartEnabled,
    setMinimizeToTray,
    setupAndStartNode,
    startPairing,
    stopManagedNode,
    subscribeDesktopEvents,
    syncTrayState,
    syncWindowTheme,
    unlockAndStartNode,
    updateControlledAgents,
    updateDoorbell,
    updatePeerPolicy,
    updateStorageDrop,
    updateSurfaces,
    updateTransfer,
  } from "./lib/api";
  import { formatNodeDisplayName } from "./lib/humanize";
  import { getMessages } from "./lib/i18n";
  import type {
    AgentExecutionMode,
    AgentsResponse,
    AppLocale,
    AppTheme,
    AsyncJobRecord,
    AuditResponse,
    BootstrapStatus,
    ComputeResponse,
    ControlApiDiscovery,
    ControlledAgentProfile,
    ControlledAgentsResponse,
    DoorbellResponse,
    NavSection,
    NodeStatusResponse,
    PairingRecord,
    PeerPolicy,
    PendingApproval,
    PendingKnock,
    SseConnectionState,
    StartupMode,
    StorageDropResponse,
    SurfacesResponse,
    TransferResponse,
    TrustCircle,
    TrustedPeer,
  } from "./types/a2a";

  const EMPTY_AGENTS: AgentsResponse = { agents: [] };
  const EMPTY_SURFACES: SurfacesResponse = { surface_roots: [], worker_available: false };
  const EMPTY_COMPUTE: ComputeResponse = { configured: false, active_on_node: false, jobs: [] };
  const EMPTY_AUDIT: AuditResponse = { verified: true, total_events: 0, events: [] };
  const SECTION_INDEX: Record<NavSection, number> = { overview: 0, access: 1, audit: 2 };
  const TOAST_DURATION_MS = 3400;

  let section = $state<NavSection>("overview");
  let navDirection = $state<-1 | 0 | 1>(0);
  let theme = $state<AppTheme>("light");
  let locale = $state<AppLocale>("zh-CN");
  let sseState = $state<SseConnectionState>("offline");
  let commandOpen = $state(false);
  let settingsOpen = $state(false);
  let pairModalOpen = $state(false);
  let busyKill = $state(false);
  let auditPulseSeq = $state(0);

  let toast = $state<{
    id: number;
    text: string;
    isError: boolean;
    durationMs: number;
    remainingMs: number;
    paused: boolean;
  } | null>(null);
  let toastSeq = 0;
  let toastStartedAtMs = 0;

  let nodeUrl = $state<string | undefined>(undefined);
  let discovery = $state<ControlApiDiscovery | undefined>(undefined);
  let bootstrap = $state<BootstrapStatus | null>(null);
  let bootstrapLoaded = $state(!isTauriRuntime());
  let autostart = $state(false);
  let minimizeToTray = $state(true);

  let liveStatus = $state<NodeStatusResponse | null>(null);
  let liveApprovals = $state<PendingApproval[]>([]);
  let livePeers = $state<TrustedPeer[]>([]);
  let livePairings = $state<PairingRecord[]>([]);
  let liveKnocks = $state<PendingKnock[]>([]);
  let liveDoorbell = $state<DoorbellResponse | undefined>(undefined);
  let liveControlledAgents = $state<ControlledAgentsResponse | undefined>(undefined);
  let liveTransfer = $state<TransferResponse | undefined>(undefined);
  let liveStorageDrop = $state<StorageDropResponse | undefined>(undefined);
  let liveJobs = $state<AsyncJobRecord[]>([]);
  let liveAgents = $state<AgentsResponse | null>(null);
  let liveSurfaces = $state<SurfacesResponse | null>(null);
  let liveCompute = $state<ComputeResponse | null>(null);
  let liveAudit = $state<AuditResponse | null>(null);
  let approvalSyncedAtMs = $state(Date.now());

  let previewManualOpen = $state(false);
  let previewUrl = $state("http://127.0.0.1:41234");
  let previewToken = $state("");
  let previewBusy = $state(false);
  let previewError = $state<string | null>(null);

  let toastTimer: number | null = null;

  let m = $derived(getMessages(locale));
  let connected = $derived(liveStatus !== null);
  let showOnboarding = $derived(isTauriRuntime() && !connected && bootstrap !== null);

  let activeAgents = $derived(liveAgents ?? EMPTY_AGENTS);
  let activeSurfaces = $derived(liveSurfaces ?? EMPTY_SURFACES);
  let activeCompute = $derived(liveCompute ?? EMPTY_COMPUTE);
  let activeAudit = $derived(liveAudit ?? EMPTY_AUDIT);

  let nodeLabel = $derived(
    liveStatus
      ? formatNodeDisplayName(liveStatus.node.org_id, liveStatus.node.principal_id, locale)
      : formatNodeDisplayName(bootstrap?.configured_org_id, bootstrap?.configured_principal_id, locale),
  );

  function navigateTo(next: NavSection) {
    if (next === section) return;
    navDirection = SECTION_INDEX[next] > SECTION_INDEX[section] ? 1 : -1;
    section = next;
  }

  function scheduleToastTimer(ms: number) {
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    toastStartedAtMs = Date.now();
    toastTimer = window.setTimeout(() => {
      toast = null;
      toastTimer = null;
    }, Math.max(0, ms));
  }

  function showToast(text: string, isError = false) {
    toastSeq += 1;
    toast = {
      id: toastSeq,
      text,
      isError,
      durationMs: TOAST_DURATION_MS,
      remainingMs: TOAST_DURATION_MS,
      paused: false,
    };
    scheduleToastTimer(TOAST_DURATION_MS);
  }

  function pauseToast() {
    if (!toast || toast.paused) return;
    const elapsed = Math.max(0, Date.now() - toastStartedAtMs);
    const remainingMs = Math.max(0, toast.remainingMs - elapsed);
    if (toastTimer !== null) {
      window.clearTimeout(toastTimer);
      toastTimer = null;
    }
    toast = { ...toast, remainingMs, paused: true };
  }

  function resumeToast() {
    if (!toast || !toast.paused) return;
    if (toast.remainingMs <= 0) {
      toast = null;
      return;
    }
    toast = { ...toast, paused: false };
    scheduleToastTimer(toast.remainingMs);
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
    void syncTrayState(connected, liveApprovals.length, Boolean(liveStatus?.kill_switch.active));
  });

  onDestroy(() => {
    previewToken = "";
    if (toastTimer !== null) window.clearTimeout(toastTimer);
  });

  function resetLiveState() {
    liveStatus = null;
    liveApprovals = [];
    livePeers = [];
    livePairings = [];
    liveKnocks = [];
    liveDoorbell = undefined;
    liveControlledAgents = undefined;
    liveTransfer = undefined;
    liveStorageDrop = undefined;
    liveJobs = [];
    liveAgents = null;
    liveSurfaces = null;
    liveCompute = null;
    liveAudit = null;
    sseState = "offline";
    nodeUrl = undefined;
    discovery = undefined;
    settingsOpen = false;
    commandOpen = false;
    pairModalOpen = false;
  }

  async function refreshLive() {
    const [
      st,
      appResp,
      peersResp,
      pairResp,
      agentsResp,
      surfResp,
      compResp,
      auditResp,
      knocksResp,
      doorbellResp,
      ctrlResp,
      transferResp,
      dropResp,
      jobsResp,
    ] = await Promise.all([
      fetchStatus(),
      fetchApprovals(),
      fetchPeers(),
      fetchPairings(),
      fetchAgents(),
      fetchSurfaces(),
      fetchCompute(),
      fetchAudit(200),
      fetchKnocks().catch(() => ({ knocks: [] })),
      fetchDoorbell().catch(() => undefined),
      fetchControlledAgents().catch(() => undefined),
      fetchTransfer().catch(() => undefined),
      fetchStorageDrop().catch(() => undefined),
      fetchJobs().catch(() => ({ jobs: [], active_count: 0 })),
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
    liveKnocks = knocksResp?.knocks || [];
    liveDoorbell = doorbellResp;
    liveControlledAgents = ctrlResp;
    liveTransfer = transferResp;
    liveStorageDrop = dropResp;
    liveJobs = jobsResp?.jobs || [];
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
        liveStatus = res.status;
        await refreshLive();
        await refreshBootstrap();
        showToast(m.toastConnected);
        return true;
      }
      resetLiveState();
      await refreshBootstrap();
      if (explicit) {
        showToast(m.toastProbeFailed, true);
      }
      return false;
    } catch (err) {
      resetLiveState();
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
          total_events: Math.max(
            liveAudit.total_events + 1,
            merged[0]?.sequence ?? liveAudit.total_events,
          ),
          events: merged,
        };
        auditPulseSeq += 1;
      },
      onSseApproval: (pending) => {
        liveApprovals = pending;
        approvalSyncedAtMs = Date.now();
      },
      onSseKnock: (pending) => {
        liveKnocks = pending;
      },
      onSseJob: (jobs) => {
        liveJobs = jobs;
      },
      onSseError: (payload) => {
        if (liveAudit) liveAudit = { ...liveAudit, verified: false };
        showToast(
          payload.error ? `${m.toastAuditBroken}: ${payload.error}` : m.toastAuditBroken,
          true,
        );
      },
      onWindowFocused: () => {
        if (liveApprovals.length > 0) {
          settingsOpen = false;
          navigateTo("overview");
        }
      },
      onRefreshRequested: () => {
        if (connected) {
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

  // Gently refresh live peer presence while connected so green/grey online
  // indicators update automatically after cold-start or remote reconnects
  // without waiting for manual clicks.
  $effect(() => {
    if (!connected || livePeers.length === 0) return;
    let cancelled = false;
    const timer = window.setInterval(() => {
      if (cancelled || (typeof document !== "undefined" && document.hidden)) return;
      void fetchPeers()
        .then((res) => {
          if (!cancelled) livePeers = res.peers;
        })
        .catch(() => {
          // Ignore transient poll errors; next tick will retry.
        });
    }, 15_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  });

  function onGlobalKeydown(e: KeyboardEvent) {
    if (!connected) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      commandOpen = !commandOpen;
      return;
    }

    if (commandOpen || pairModalOpen || settingsOpen) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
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

    if (e.key === "1") {
      e.preventDefault();
      navigateTo("overview");
    } else if (e.key === "2") {
      e.preventDefault();
      navigateTo("access");
    } else if (e.key === "3") {
      e.preventDefault();
      navigateTo("audit");
    }
  }

  async function handleConnectManual(url: string, token: string) {
    const res = await connectManual(url, token);
    if (res.connected && res.status) {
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
        nodeUrl = res.url;
        discovery = res.discovery;
        liveStatus = res.status;
        await refreshLive();
        await refreshBootstrap();
        if (params.mode === "cross_device") {
          navigateTo("access");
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
    relayMode?: StartupMode,
  ) {
    const wasRunning = Boolean(liveStatus);
    try {
      const res = await unlockAndStartNode({
        passphrase,
        relayUrl,
        allowInsecureLoopback: allowLoopback,
        relayMode,
      });
      if (res.connected && res.status) {
        nodeUrl = res.url;
        discovery = res.discovery;
        liveStatus = res.status;
        await refreshLive();
        await refreshBootstrap();
        showToast(wasRunning && relayUrl ? m.toastRelaySwitched : m.toastConnected);
      }
    } catch (err) {
      await refreshBootstrap();
      if (liveStatus && !bootstrap?.managed_running) {
        const probe = await probeLocalNode().catch(() => null);
        if (!probe?.connected) {
          resetLiveState();
        }
      }
      throw err;
    }
  }

  async function handleStopManagedNode() {
    try {
      await stopManagedNode();
      resetLiveState();
      await refreshBootstrap();
      showToast(m.toastNodeStopped);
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
    await decideApproval(
      approvalId,
      decision,
      decision === "deny" ? "rejected in desktop console" : undefined,
    );
    showToast(decision === "allow_once" ? m.toastApproved : m.toastDenied);
    await refreshLive();
  }

  function handleDismissExpired(approvalId: string) {
    liveApprovals = liveApprovals.filter((a) => a.approval_id !== approvalId);
  }

  async function handleToggleKill() {
    if (!liveStatus) return;
    busyKill = true;
    try {
      const active = liveStatus.kill_switch.active;
      if (active) {
        await resumeNode();
        await refreshLive();
        showToast(m.toastKillResumed);
      } else {
        await engageKillSwitch("triggered in desktop console");
        await refreshLive();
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
      await revokePeer(orgId);
      await refreshLive();
      showToast(m.toastPeerRevoked);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleCreatePairing(
    ttl: string,
    allowLoopback: boolean,
    scoped?: { circle?: TrustCircle; label?: string; policy?: PeerPolicy },
  ) {
    const res = await createPairing(ttl, allowLoopback, scoped);
    await refreshLive();
    return res;
  }

  async function handleUpdatePeerPolicy(payload: {
    org_id: string;
    circle: TrustCircle;
    label?: string;
    policy?: PeerPolicy;
  }) {
    try {
      await updatePeerPolicy(payload);
      await refreshLive();
      showToast(m.toastPeerPolicySaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
      throw err;
    }
  }

  async function handleDecideKnock(
    knockId: string,
    action: "reject" | "block" | "allow_guest_once" | "promote_friend",
    knock: PendingKnock,
  ) {
    try {
      const payload: Record<string, unknown> = { knock_id: knockId, action };
      if (action === "allow_guest_once") {
        payload.ttl_secs = 1800;
      } else if (action === "promote_friend") {
        payload.label = knock.sender_name;
        payload.policy = {
          allowed_surface_kinds: [knock.requested_surface_kind],
          allowed_surface_ids: [knock.requested_surface_id],
          approval_mode: "always_ask",
        };
      }
      await decideKnock(payload);
      await refreshLive();
      showToast(m.toastKnockDecided);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleSaveDoorbell(payload: Record<string, unknown>) {
    try {
      await updateDoorbell(payload);
      await refreshLive();
      showToast(m.toastDoorbellSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleSaveControlledAgents(profiles: ControlledAgentProfile[]) {
    try {
      await updateControlledAgents({ profiles });
      await refreshLive();
      showToast(m.toastControlledAgentsSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleSaveTransfer(payload: Record<string, unknown>) {
    try {
      await updateTransfer(payload);
      await refreshLive();
      showToast(m.toastTransferSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleSaveStorageDrop(payload: Record<string, unknown>) {
    try {
      await updateStorageDrop(payload);
      await refreshLive();
      showToast(m.toastStorageDropSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleCancelJob(jobId: string) {
    try {
      await cancelJob(jobId);
      await refreshLive();
      showToast(m.toastJobCancelled);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleStartPairing(ttl: string, allowLoopback: boolean) {
    const res = await startPairing(ttl, allowLoopback);
    await refreshLive();
    return res;
  }

  async function handlePollPairing(pairingId: string) {
    return pollPairing(pairingId);
  }

  async function handleConfirmPairing(pairingId: string) {
    const res = await confirmPairing(pairingId);
    await refreshLive();
    return res;
  }

  async function handleLookupPairing(shortCode: string, allowLoopback: boolean) {
    return lookupPairing(shortCode, allowLoopback);
  }

  async function handleRespondPairing(pairingId: string) {
    const res = await respondPairing(pairingId);
    await refreshLive();
    return res;
  }

  async function handleAcceptPairing(code: string, allowLoopback: boolean) {
    const res = await acceptPairing(code, allowLoopback);
    await refreshLive();
    return res;
  }

  async function handleRevokePairing(pairingId: string) {
    try {
      await revokePairing(pairingId);
      await refreshLive();
      showToast(m.toastPairingVoided);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
    }
  }

  async function handleSaveAgents(
    selectedIds: string[],
    defaultAgent: string,
    workdir: string,
    executionModes?: Record<string, AgentExecutionMode>,
  ) {
    try {
      await selectAgents({
        selected_agents: selectedIds,
        default_agent: defaultAgent || undefined,
        allowed_workdir: workdir || undefined,
        ...(executionModes ? { agent_execution_modes: executionModes } : {}),
      });
      await refreshLive();
      showToast(m.toastAgentsSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
      throw err;
    }
  }

  async function handleSaveSurfaces(roots: string[], maxOutputBytes?: number, timeoutMs?: number) {
    try {
      await updateSurfaces({
        surface_roots: roots,
        max_output_bytes: maxOutputBytes,
        timeout_ms: timeoutMs,
      });
      await refreshLive();
      showToast(m.toastFoldersSaved);
    } catch (err) {
      showToast(err instanceof Error ? err.message : "Failed", true);
      throw err;
    }
  }

  async function handleReloadAudit() {
    try {
      liveAudit = await fetchAudit(200);
      showToast(
        liveAudit.verified ? m.toastAuditReverified : m.toastAuditBroken,
        !liveAudit.verified,
      );
    } catch (err) {
      showToast(err instanceof Error ? err.message : m.toastAuditBroken, true);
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

  async function submitPreviewManual(e: SubmitEvent) {
    e.preventDefault();
    previewError = null;
    previewBusy = true;
    try {
      await handleConnectManual(previewUrl, previewToken);
      previewToken = "";
    } catch (err) {
      previewError = err instanceof Error ? err.message : String(err);
    } finally {
      previewBusy = false;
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
    onToggleTheme={() => applyTheme(theme === "light" ? "dark" : "light")}
    onToggleLocale={() => applyLocale(locale === "zh-CN" ? "en" : "zh-CN")}
    onSetupAndStart={handleSetupAndStart}
    onUnlockAndStart={handleUnlockAndStart}
    onConnectManual={handleConnectManual}
    onProbeLocal={() => runProbe(true)}
  />
{:else if connected && liveStatus}
  <div class="app-shell">
    <TopNav
      active={section}
      {nodeLabel}
      {connected}
      {sseState}
      killActive={liveStatus.kill_switch.active}
      {busyKill}
      pendingCount={liveApprovals.length}
      {settingsOpen}
      relayUrl={liveStatus.relay.relay_url || bootstrap?.configured_relay_url}
      managedRelayRunning={Boolean(bootstrap?.managed_relay_running)}
      configuredRelayMode={bootstrap?.configured_relay_mode}
      {m}
      onSelect={navigateTo}
      onOpenCommand={() => (commandOpen = true)}
      onRefresh={() => {
        void refreshLive().catch((err) => {
          showToast(err instanceof Error ? err.message : "Refresh failed", true);
        });
      }}
      onOpenSettings={() => (settingsOpen = !settingsOpen)}
      onToggleKill={() => void handleToggleKill()}
    />

    <main class="stage">
      {#key section}
        <div
          class={[
            "stage-view",
            navDirection > 0 && "dir-next",
            navDirection < 0 && "dir-prev",
          ]}
        >
          {#if section === "overview"}
            <OverviewWorkspace
              status={liveStatus}
              {nodeLabel}
              approvals={liveApprovals}
              {approvalSyncedAtMs}
              peers={livePeers}
              knocks={liveKnocks}
              jobs={liveJobs}
              agents={activeAgents}
              surfaces={activeSurfaces}
              compute={activeCompute}
              audit={activeAudit}
              {auditPulseSeq}
              {sseState}
              relayUrl={liveStatus.relay.relay_url || bootstrap?.configured_relay_url}
              managedRelayRunning={Boolean(bootstrap?.managed_relay_running)}
              configuredRelayMode={bootstrap?.configured_relay_mode}
              {locale}
              {busyKill}
              shortcutsDisabled={commandOpen || pairModalOpen || settingsOpen}
              {m}
              onDecide={handleDecideApproval}
              onDecideKnock={handleDecideKnock}
              onCancelJob={handleCancelJob}
              onUpdatePeerPolicy={handleUpdatePeerPolicy}
              onDismissExpired={handleDismissExpired}
              onResumeNode={handleToggleKill}
              onReloadAudit={handleReloadAudit}
              onSaveAgents={handleSaveAgents}
              onRevokePeer={handleRevokePeer}
              onOpenPairModal={() => (pairModalOpen = true)}
              onOpenAccess={() => navigateTo("access")}
              onOpenAudit={() => navigateTo("audit")}
            />
          {:else if section === "access"}
            <AccessWorkspace
              peers={livePeers}
              pairings={livePairings}
              agents={activeAgents}
              surfaces={activeSurfaces}
              compute={activeCompute}
              doorbell={liveDoorbell}
              controlledAgents={liveControlledAgents}
              transfer={liveTransfer}
              storageDrop={liveStorageDrop}
              {pairModalOpen}
              localOrgId={liveStatus.node.org_id}
              localFingerprint={liveStatus.node.org_key_fingerprint}
              relayUrl={liveStatus.relay.relay_url || bootstrap?.configured_relay_url}
              {locale}
              {m}
              onOpenPairModal={() => (pairModalOpen = true)}
              onClosePairModal={() => (pairModalOpen = false)}
              onRevokePeer={handleRevokePeer}
              onUpdatePeerPolicy={handleUpdatePeerPolicy}
              onCreatePairing={handleCreatePairing}
              onStartPairing={handleStartPairing}
              onPollPairing={handlePollPairing}
              onConfirmPairing={handleConfirmPairing}
              onLookupPairing={handleLookupPairing}
              onRespondPairing={handleRespondPairing}
              onAcceptPairing={handleAcceptPairing}
              onRevokePairing={handleRevokePairing}
              onSaveAgents={handleSaveAgents}
              onSaveSurfaces={handleSaveSurfaces}
              onSaveDoorbell={handleSaveDoorbell}
              onSaveControlledAgents={handleSaveControlledAgents}
              onSaveTransfer={handleSaveTransfer}
              onSaveStorageDrop={handleSaveStorageDrop}
            />
          {:else if section === "audit"}
            <AuditWorkspace
              audit={activeAudit}
              {locale}
              {m}
              onReload={handleReloadAudit}
            />
          {/if}
        </div>
      {/key}
    </main>
  </div>

  <SettingsSheet
    open={settingsOpen}
    status={liveStatus}
    {theme}
    {locale}
    {nodeUrl}
    {discovery}
    {bootstrap}
    {autostart}
    {minimizeToTray}
    {m}
    onClose={() => (settingsOpen = false)}
    onProbeLocal={() => runProbe(true)}
    onConnectManual={handleConnectManual}
    onStopManagedNode={handleStopManagedNode}
    onUnlockOrRestartNode={handleUnlockAndStart}
    onCopyText={handleCopyText}
    onSetTheme={applyTheme}
    onSetLocale={applyLocale}
    onToggleMinimizeToTray={handleToggleMinimizeToTray}
    onToggleAutostart={handleToggleAutostart}
  />

  {#if section !== "access"}
    <PairingModal
      open={pairModalOpen}
      {m}
      localOrgId={liveStatus.node.org_id}
      localFingerprint={liveStatus.node.org_key_fingerprint}
      relayUrl={liveStatus.relay.relay_url || bootstrap?.configured_relay_url}
      onClose={() => (pairModalOpen = false)}
      onCreatePairing={handleCreatePairing}
      onStartPairing={handleStartPairing}
      onPollPairing={handlePollPairing}
      onConfirmPairing={handleConfirmPairing}
      onLookupPairing={handleLookupPairing}
      onRespondPairing={handleRespondPairing}
      onAcceptPairing={handleAcceptPairing}
    />
  {/if}

  <CommandPalette
    open={commandOpen}
    killActive={liveStatus.kill_switch.active}
    {m}
    onClose={() => (commandOpen = false)}
    onNavigate={(s) => {
      settingsOpen = false;
      navigateTo(s);
    }}
    onOpenSettings={() => (settingsOpen = true)}
    onOpenPair={() => {
      settingsOpen = false;
      pairModalOpen = true;
    }}
    onToggleKill={() => void handleToggleKill()}
    onProbeLocal={() => void runProbe(true)}
    onToggleTheme={() => applyTheme(theme === "light" ? "dark" : "light")}
    onToggleLocale={() => applyLocale(locale === "zh-CN" ? "en" : "zh-CN")}
  />
{:else}
  <div class="preview-shell">
    <header class="preview-top">
      <div class="preview-brand">
        <span class="preview-brand-mark">
          <img src={logoUrl} alt="A2A-Link" class="preview-brand-logo" />
        </span>
        <span class="preview-brand-name ts-title">A2A-Link</span>
      </div>

      <div class="preview-top-actions">
        <Tooltip text={theme === "light" ? m.themeDark : m.themeLight} placement="bottom">
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            onclick={() => applyTheme(theme === "light" ? "dark" : "light")}
            aria-label={theme === "light" ? m.themeDark : m.themeLight}
          >
            <Icon name={theme === "light" ? "moon" : "sun"} size={13} />
          </button>
        </Tooltip>
        <Tooltip
          text={locale === "zh-CN" ? "Switch to English" : "切换为简体中文"}
          placement="bottom"
        >
          <button
            type="button"
            class="btn btn-sm btn-ghost"
            onclick={() => applyLocale(locale === "zh-CN" ? "en" : "zh-CN")}
          >
            <Icon name="globe" size={13} />
            <span>{m.langSwitchLabel}</span>
          </button>
        </Tooltip>
      </div>
    </header>

    <main class="preview-stage">
      <div class="preview-card">
        <div class="preview-status-row">
          <span class="dot dot-muted"></span>
          <span>{m.statusOffline}</span>
        </div>
        <h1 class="ts-title">{m.previewTitle}</h1>
        <p>{m.previewBody}</p>

        <div class="preview-actions">
          <button type="button" class="btn btn-primary" onclick={() => void runProbe(true)}>
            <Icon name="refresh" size={13} />
            <span>{m.previewRetryBtn}</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary"
            aria-expanded={previewManualOpen}
            onclick={() => (previewManualOpen = !previewManualOpen)}
          >
            <span>{m.previewManualToggle}</span>
          </button>
        </div>

        {#if previewManualOpen}
          <form class="preview-manual-form" onsubmit={(e) => void submitPreviewManual(e)}>
            <label class="preview-field">
              <span>{m.settingsUrlLabel}</span>
              <input
                bind:value={previewUrl}
                class="field mono"
                placeholder="http://127.0.0.1:41234"
                disabled={previewBusy}
              />
            </label>
            <label class="preview-field">
              <span>{m.settingsTokenLabel}</span>
              <input
                type="password"
                autocomplete="off"
                bind:value={previewToken}
                class="field mono"
                placeholder={m.settingsTokenPlaceholder}
                disabled={previewBusy}
              />
            </label>
            {#if previewError}
              <div class="preview-error" role="alert">{previewError}</div>
            {/if}
            <button type="submit" class="btn btn-primary" disabled={previewBusy}>
              {previewBusy ? m.settingsConnecting : m.settingsConnectBtn}
            </button>
          </form>
        {/if}
      </div>
    </main>
  </div>
{/if}

{#if toast}
  {#key toast.id}
    <div
      class={["toast", toast.isError && "error", toast.paused && "paused"]}
      role="status"
      aria-live="polite"
      onmouseenter={pauseToast}
      onmouseleave={resumeToast}
      onfocusin={pauseToast}
      onfocusout={resumeToast}
    >
      <div class="toast-body">
        <span class={["dot", toast.isError ? "dot-danger" : "dot-ok"]}></span>
        <span>{toast.text}</span>
      </div>
      <div
        class="toast-progress"
        style="animation-duration: {toast.durationMs}ms; animation-play-state: {toast.paused ? 'paused' : 'running'};"
      ></div>
    </div>
  {/key}
{/if}

<style>
  .stage {
    flex: 1;
    min-width: 0;
    min-height: 0;
    overflow: hidden;
  }

  .stage-view {
    height: 100%;
    width: 100%;
    animation: stage-enter-fade 180ms var(--ease-out-quart) backwards;
  }

  .stage-view.dir-next {
    animation: stage-enter-next 180ms var(--ease-out-quart) backwards;
  }

  .stage-view.dir-prev {
    animation: stage-enter-prev 180ms var(--ease-out-quart) backwards;
  }

  @keyframes stage-enter-fade {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @keyframes stage-enter-next {
    from {
      opacity: 0;
      transform: translateX(10px);
    }
    to {
      opacity: 1;
      transform: translateX(0);
    }
  }

  @keyframes stage-enter-prev {
    from {
      opacity: 0;
      transform: translateX(-10px);
    }
    to {
      opacity: 1;
      transform: translateX(0);
    }
  }

  .boot-blank {
    height: 100vh;
    width: 100vw;
    background: var(--bg);
  }

  .preview-shell {
    display: flex;
    flex-direction: column;
    height: 100vh;
    width: 100vw;
    background: var(--bg);
    color: var(--ink);
  }

  .preview-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 54px;
    padding: 0 22px;
    border-bottom: 1px solid var(--line);
    background: var(--nav-bg);
  }

  .preview-brand {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }

  .preview-brand-mark {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    display: grid;
    place-items: center;
  }

  .preview-brand-logo {
    width: 19px;
    height: 19px;
    object-fit: contain;
    display: block;
  }

  :global([data-theme="dark"]) .preview-brand-logo {
    filter: invert(1);
  }

  .preview-brand-name {
    font-size: var(--text-body);
    color: var(--ink);
  }

  .preview-top-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .preview-stage {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-6);
  }

  .preview-card {
    width: 100%;
    max-width: 480px;
    padding: var(--space-6);
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: var(--shadow-modal);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .preview-status-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .preview-card h1 {
    margin: 0;
    font-size: var(--text-title);
    line-height: var(--leading-title);
    color: var(--ink);
  }

  .preview-card p {
    margin: 0;
    font-size: var(--text-sub);
    color: var(--muted);
    line-height: var(--leading-body);
  }

  .preview-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
    margin-top: 2px;
  }

  .preview-manual-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding-top: var(--space-3);
    border-top: 1px solid var(--line);
  }

  .preview-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .preview-error {
    padding: var(--space-2) 10px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent-line);
    font-size: var(--text-sub);
  }

  .toast {
    position: fixed;
    right: var(--space-4);
    bottom: var(--space-4);
    z-index: 70;
    overflow: hidden;
    border-radius: var(--radius-lg);
    background: var(--surface);
    color: var(--ink);
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    box-shadow: var(--shadow-modal);
    animation: toast-enter 180ms var(--ease-out-quint) backwards;
  }

  .toast-body {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    padding: 9px var(--space-3);
  }

  .toast.error {
    color: var(--accent);
  }

  .toast-progress {
    height: 1.5px;
    width: 100%;
    background: var(--ink);
    opacity: 0.45;
    transform-origin: left center;
    animation-name: toast-countdown;
    animation-timing-function: linear;
    animation-fill-mode: forwards;
  }

  .toast.error .toast-progress {
    background: var(--accent);
    opacity: 0.7;
  }

  @keyframes toast-enter {
    from {
      opacity: 0;
      transform: translateY(8px) scale(0.98);
    }
    to {
      opacity: 1;
      transform: translateY(0) scale(1);
    }
  }

  @keyframes toast-countdown {
    from {
      transform: scaleX(1);
    }
    to {
      transform: scaleX(0);
    }
  }
</style>
