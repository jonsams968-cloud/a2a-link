<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import logoUrl from "./assets/logo.png";
  import Icon from "./components/Icon.svelte";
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
  import { formatNodeDisplayName } from "./lib/humanize";
  import { getMessages } from "./lib/i18n";
  import type {
    AgentsResponse,
    AppLocale,
    AppTheme,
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

  const EMPTY_AGENTS: AgentsResponse = { agents: [] };
  const EMPTY_SURFACES: SurfacesResponse = { surface_roots: [], worker_available: false };
  const EMPTY_COMPUTE: ComputeResponse = { configured: false, active_on_node: false, jobs: [] };
  const EMPTY_AUDIT: AuditResponse = { verified: true, total_events: 0, events: [] };

  let section = $state<NavSection>("approvals");
  let sidebarCollapsed = $state(false);
  let theme = $state<AppTheme>("light");
  let locale = $state<AppLocale>("zh-CN");
  let sseState = $state<SseConnectionState>("offline");
  let commandOpen = $state(false);
  let pairModalOpen = $state(false);
  let busyKill = $state(false);
  let toast = $state<{ text: string; isError: boolean } | null>(null);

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
    liveAgents = null;
    liveSurfaces = null;
    liveCompute = null;
    liveAudit = null;
    sseState = "offline";
    nodeUrl = undefined;
    discovery = undefined;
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
      onWindowFocused: () => {
        if (liveApprovals.length > 0) section = "approvals";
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

  function onGlobalKeydown(e: KeyboardEvent) {
    if (!connected) return;
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      commandOpen = !commandOpen;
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

  async function handleCreatePairing(ttl: string, allowLoopback: boolean) {
    const res = await createPairing(ttl, allowLoopback);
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

  async function handleSaveAgents(selectedIds: string[], defaultAgent: string, workdir: string) {
    try {
      await selectAgents({
        selected_agents: selectedIds,
        default_agent: defaultAgent || undefined,
        allowed_workdir: workdir || undefined,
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
      showToast(liveAudit.verified ? m.toastAuditReverified : m.toastAuditBroken, !liveAudit.verified);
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
  <div class={["app-shell", sidebarCollapsed && "collapsed"]}>
    <Sidebar
      active={section}
      collapsed={sidebarCollapsed}
      pendingCount={liveApprovals.length}
      auditCount={activeAudit.total_events}
      peerCount={livePeers.length}
      killActive={liveStatus.kill_switch.active}
      {connected}
      {sseState}
      relayUrl={liveStatus.relay.relay_url || bootstrap?.configured_relay_url}
      managedRelayRunning={Boolean(bootstrap?.managed_relay_running)}
      configuredRelayMode={bootstrap?.configured_relay_mode}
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
      {connected}
      {sseState}
      killActive={liveStatus.kill_switch.active}
      {busyKill}
      {m}
      onOpenCommand={() => (commandOpen = true)}
      onRefresh={() => {
        void refreshLive().catch((err) => {
          showToast(err instanceof Error ? err.message : "Refresh failed", true);
        });
      }}
      onToggleKill={() => void handleToggleKill()}
    />

    <main class="stage">
      {#if section === "approvals"}
        <ApprovalsWorkspace
          status={liveStatus}
          approvals={liveApprovals}
          {approvalSyncedAtMs}
          recentAudit={activeAudit.events}
          {locale}
          {busyKill}
          shortcutsDisabled={commandOpen || pairModalOpen}
          {m}
          onDecide={handleDecideApproval}
          onDismissExpired={handleDismissExpired}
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
          peers={livePeers}
          pairings={livePairings}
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
          status={liveStatus}
          {theme}
          {locale}
          {nodeUrl}
          {discovery}
          {bootstrap}
          {autostart}
          {minimizeToTray}
          {m}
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
      {/if}
    </main>
  </div>

  <CommandPalette
    open={commandOpen}
    killActive={liveStatus.kill_switch.active}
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
        <button
          type="button"
          class="btn btn-sm btn-ghost"
          onclick={() => applyTheme(theme === "light" ? "dark" : "light")}
          title={theme === "light" ? m.themeDark : m.themeLight}
          aria-label={theme === "light" ? m.themeDark : m.themeLight}
        >
          <Icon name={theme === "light" ? "moon" : "sun"} size={13} />
        </button>
        <button
          type="button"
          class="btn btn-sm btn-ghost"
          onclick={() => applyLocale(locale === "zh-CN" ? "en" : "zh-CN")}
          title={locale === "zh-CN" ? "Switch to English" : "切换为简体中文"}
        >
          <Icon name="globe" size={13} />
          <span>{m.langSwitchLabel}</span>
        </button>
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
    height: 50px;
    padding: 0 22px;
    border-bottom: 1px solid var(--line);
    background: var(--rail);
  }

  .preview-brand {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }

  .preview-brand-mark {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: var(--surface);
    box-shadow: 0 0 0 1px var(--line);
    display: grid;
    place-items: center;
  }

  .preview-brand-logo {
    width: 20px;
    height: 20px;
    object-fit: contain;
    display: block;
  }

  :global([data-theme="dark"]) .preview-brand-logo {
    filter: invert(1);
  }

  .preview-brand-name {
    font-size: 14px;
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
    padding: 24px;
  }

  .preview-card {
    width: 100%;
    max-width: 480px;
    padding: 26px 28px;
    border-radius: var(--radius-lg);
    background: var(--surface);
    box-shadow: var(--shadow-modal);
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .preview-status-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 12px;
    color: var(--muted);
  }

  .preview-card h1 {
    margin: 0;
    font-size: 18px;
    color: var(--ink);
  }

  .preview-card p {
    margin: 0;
    font-size: 12.5px;
    color: var(--muted);
    line-height: 1.55;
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
    padding-top: 12px;
    border-top: 1px solid var(--line);
  }

  .preview-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: 12px;
    color: var(--ink-2);
  }

  .preview-error {
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent-line);
    font-size: 12px;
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
