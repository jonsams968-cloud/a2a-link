<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import ComputeDetailContent from "./ComputeDetailContent.svelte";
  import DetailSheet from "./DetailSheet.svelte";
  import Icon from "./Icon.svelte";
  import PairingModal from "./PairingModal.svelte";
  import PeerDetailContent from "./PeerDetailContent.svelte";
  import Tooltip from "./Tooltip.svelte";
  import { formatAgentVersion, formatFutureExpiry, formatPeerDisplayName } from "../lib/humanize";
  import { pointerSurface } from "../lib/pointer";
  import type { Messages } from "../lib/i18n";
  import type {
    AgentExecutionMode,
    AgentsResponse,
    AppLocale,
    ComputeJobSummary,
    ComputeResponse,
    ControlledAgentProfile,
    ControlledAgentsResponse,
    DiscoveredAgent,
    DoorbellResponse,
    PairingConfirmResponse,
    PairingLookupResponse,
    PairingPollResponse,
    PairingRecord,
    PairingRespondResponse,
    PairingStartResponse,
    PeerPolicy,
    StorageDropResponse,
    SurfacesResponse,
    TransferResponse,
    TrustCircle,
    TrustedPeer,
  } from "../types/a2a";

  interface Props {
    peers: TrustedPeer[];
    pairings: PairingRecord[];
    agents: AgentsResponse;
    surfaces: SurfacesResponse;
    compute: ComputeResponse;
    doorbell?: DoorbellResponse;
    controlledAgents?: ControlledAgentsResponse;
    transfer?: TransferResponse;
    storageDrop?: StorageDropResponse;
    pairModalOpen: boolean;
    localOrgId?: string;
    localFingerprint?: string;
    relayUrl?: string;
    locale: AppLocale;
    m: Messages;
    onOpenPairModal: () => void;
    onClosePairModal: () => void;
    onRevokePeer: (orgId: string) => Promise<void>;
    onUpdatePeerPolicy?: (payload: {
      org_id: string;
      circle: TrustCircle;
      label?: string;
      policy?: PeerPolicy;
    }) => Promise<void>;
    onCreatePairing: (
      ttl: string,
      allowLoopback: boolean,
      scoped?: {
        circle?: TrustCircle;
        label?: string;
        policy?: PeerPolicy;
      },
    ) => Promise<{ pairing_id: string; code: string; expires_at: string }>;
    onStartPairing?: (ttl: string, allowLoopback: boolean) => Promise<PairingStartResponse>;
    onPollPairing?: (pairingId: string) => Promise<PairingPollResponse>;
    onConfirmPairing?: (pairingId: string) => Promise<PairingConfirmResponse>;
    onLookupPairing?: (
      shortCode: string,
      allowLoopback: boolean,
    ) => Promise<PairingLookupResponse>;
    onRespondPairing?: (pairingId: string) => Promise<PairingRespondResponse>;
    onAcceptPairing: (
      code: string,
      allowLoopback: boolean,
    ) => Promise<{ peer_org_id: string; kind: string; ack_code?: string }>;
    onRevokePairing: (pairingId: string) => Promise<void>;
    onSaveAgents: (
      selectedIds: string[],
      defaultAgent: string,
      workdir: string,
      executionModes?: Record<string, AgentExecutionMode>,
    ) => Promise<void>;
    onSaveSurfaces: (roots: string[], maxOutputBytes?: number, timeoutMs?: number) => Promise<void>;
    onSaveDoorbell?: (payload: Record<string, unknown>) => Promise<void>;
    onSaveControlledAgents?: (profiles: ControlledAgentProfile[]) => Promise<void>;
    onSaveTransfer?: (payload: Record<string, unknown>) => Promise<void>;
    onSaveStorageDrop?: (payload: Record<string, unknown>) => Promise<void>;
  }

  let {
    peers,
    pairings,
    agents,
    surfaces,
    compute,
    doorbell,
    controlledAgents,
    transfer,
    storageDrop,
    pairModalOpen,
    localOrgId,
    localFingerprint,
    relayUrl,
    locale,
    m,
    onOpenPairModal,
    onClosePairModal,
    onRevokePeer,
    onUpdatePeerPolicy,
    onCreatePairing,
    onStartPairing,
    onPollPairing,
    onConfirmPairing,
    onLookupPairing,
    onRespondPairing,
    onAcceptPairing,
    onRevokePairing,
    onSaveAgents,
    onSaveSurfaces,
    onSaveDoorbell,
    onSaveControlledAgents,
    onSaveTransfer,
    onSaveStorageDrop,
  }: Props = $props();

  type ActiveSheet =
    | { kind: "peer"; orgId: string }
    | { kind: "compute"; jobId: string }
    | null;

  let activeSheet = $state<ActiveSheet>(null);
  let circleFilter = $state<"all" | TrustCircle>("all");
  let pairInitialCircle = $state<TrustCircle>("self_device");
  let doorbellOpen = $state(false);

  // Doorbell drafts
  let doorbellEnabled = $state(false);
  let doorbellRelayHint = $state("");

  // Controlled Agent Surface drafts
  let ctrlProfileId = $state("");
  let ctrlAgentId = $state("codex");
  let ctrlWorkdir = $state("");
  let ctrlIsoDir = $state("");
  let ctrlDomainsText = $state("");
  let ctrlRequireApproval = $state(true);

  // Transfer Surface drafts
  let transferEnabled = $state(false);
  let transferMaxBytes = $state<string | number>("268435456");
  let transferConcurrency = $state<string | number>("4");
  let transferTimeoutMs = $state<string | number>("120000");

  // Local Storage Drop Surface drafts
  let dropEnabled = $state(false);
  let dropRootDir = $state("");
  let dropTotalBytes = $state<string | number>("1073741824");
  let dropSlotBytes = $state<string | number>("268435456");
  let dropTtlSecs = $state<string | number>("1800");

  $effect(() => {
    if (doorbell) {
      doorbellEnabled = doorbell.config.enabled;
      doorbellRelayHint = doorbell.config.public_relay_hint ?? "";
    }
  });

  $effect(() => {
    if (transfer) {
      transferEnabled = transfer.config.enabled;
      transferMaxBytes = String(transfer.config.max_bytes);
      transferConcurrency = String(transfer.config.max_concurrent);
      transferTimeoutMs = String(transfer.config.timeout_ms);
    }
  });

  $effect(() => {
    if (storageDrop) {
      dropEnabled = storageDrop.config.enabled;
      dropRootDir = storageDrop.config.root_dir ?? "";
      dropTotalBytes = String(storageDrop.config.max_total_bytes);
      dropSlotBytes = String(storageDrop.config.max_slot_bytes);
      dropTtlSecs = String(storageDrop.config.default_ttl_secs);
    }
  });

  const BUILTIN_AGENT_IDS = new Set(["codex", "agy", "gemini", "opencode", "claude"]);

  function isBuiltinAgent(agent: DiscoveredAgent): boolean {
    return agent.kind ? agent.kind === "builtin" : BUILTIN_AGENT_IDS.has(agent.id);
  }

  function snapshotExecutionModes(source: AgentsResponse): Record<string, AgentExecutionMode> {
    const modes: Record<string, AgentExecutionMode> = {};
    for (const agent of source.agents) {
      if (!isBuiltinAgent(agent)) continue;
      modes[agent.id] =
        agent.execution_mode ?? source.agent_execution_modes?.[agent.id] ?? "safe";
    }
    return modes;
  }

  // Capability drafts
  let selectedIds = $state<string[]>([]);
  let defaultAgent = $state("");
  let workdir = $state("");
  let executionModes = $state<Record<string, AgentExecutionMode>>({});
  let roots = $state<string[]>([]);
  let newRoot = $state("");
  let maxBytes = $state<string | number>("262144");
  let timeoutMs = $state<string | number>("15000");
  let showQuotaAdvanced = $state(false);
  let saving = $state<string | null>(null);

  $effect(() => {
    selectedIds = agents.agents.filter((a) => a.selected).map((a) => a.id);
    defaultAgent = agents.default_agent || "";
    workdir = agents.allowed_workdir || "";
    executionModes = snapshotExecutionModes(agents);
  });

  $effect(() => {
    roots = [...(surfaces.surface_roots || [])];
    maxBytes = String(surfaces.max_output_bytes ?? 262144);
    timeoutMs = String(surfaces.timeout_ms ?? 15000);
  });

  let agentsDirty = $derived(
    workdir !== (agents.allowed_workdir || "") ||
      defaultAgent !== (agents.default_agent || ""),
  );

  let quotaDirty = $derived(
    String(maxBytes ?? "") !== String(surfaces.max_output_bytes ?? 262144) ||
      String(timeoutMs ?? "") !== String(surfaces.timeout_ms ?? 15000),
  );

  let selectedPeer = $derived.by<TrustedPeer | null>(() => {
    const s = activeSheet;
    if (!s || s.kind !== "peer") return null;
    return peers.find((p) => p.org_id === s.orgId) ?? null;
  });

  let selectedJob = $derived.by<ComputeJobSummary | null>(() => {
    const s = activeSheet;
    if (!s || s.kind !== "compute") return null;
    return compute.jobs.find((j) => j.id === s.jobId) ?? null;
  });

  let pendingPairings = $derived(
    pairings.filter((p) => p.status === "pending" && !p.expired),
  );

  let capSeparator = $derived(locale === "en" ? ", " : "、");

  let peerRows = $derived(
    peers
      .filter((peer) => {
        if (circleFilter === "all") return true;
        return (peer.metadata?.circle ?? "self_device") === circleFilter;
      })
      .map((peer) => ({
        peer,
        circle: (peer.metadata?.circle ?? "self_device") as TrustCircle,
        capsText: peerCapabilities(peer).join(capSeparator) || "-",
      })),
  );

  function circleLabel(c: TrustCircle): string {
    if (c === "friend") return m.circleFriend;
    if (c === "guest") return m.circleGuest;
    return m.circleSelfDevice;
  }

  async function saveDoorbellSettings(unblockTarget?: string) {
    if (!onSaveDoorbell) return;
    saving = "doorbell";
    try {
      await onSaveDoorbell({
        enabled: doorbellEnabled,
        public_relay_hint: doorbellRelayHint.trim(),
        unblock: unblockTarget,
      });
    } finally {
      saving = null;
    }
  }

  async function addControlledProfile() {
    if (!onSaveControlledAgents || !ctrlProfileId.trim() || !ctrlWorkdir.trim()) return;
    const domains = ctrlDomainsText
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const existing = controlledAgents?.profiles ?? [];
    const next: ControlledAgentProfile[] = [
      ...existing.filter((p) => p.id !== ctrlProfileId.trim()),
      {
        id: ctrlProfileId.trim(),
        agent_id: ctrlAgentId.trim() || "codex",
        workdir: ctrlWorkdir.trim(),
        isolated_profile_dir: ctrlIsoDir.trim() || undefined,
        allowed_domains: domains,
        require_approval: ctrlRequireApproval,
        timeout_ms: 60000,
        max_output_bytes: 65536,
      },
    ];
    saving = "controlled";
    try {
      await onSaveControlledAgents(next);
      ctrlProfileId = "";
      ctrlDomainsText = "";
    } finally {
      saving = null;
    }
  }

  async function saveTransferSettings() {
    if (!onSaveTransfer) return;
    saving = "transfer";
    try {
      await onSaveTransfer({
        version: "a2a-transfer/v1",
        enabled: transferEnabled,
        max_bytes: Number(transferMaxBytes) || 268435456,
        max_concurrent: Number(transferConcurrency) || 4,
        timeout_ms: Number(transferTimeoutMs) || 120000,
        default_chunk_size: 65536,
      });
    } finally {
      saving = null;
    }
  }

  async function saveStorageDropSettings() {
    if (!onSaveStorageDrop) return;
    saving = "drop";
    try {
      await onSaveStorageDrop({
        version: "a2a-storage-drop/v1",
        enabled: dropEnabled,
        root_dir: dropRootDir.trim() || undefined,
        max_total_bytes: Number(dropTotalBytes) || 1073741824,
        max_slot_bytes: Number(dropSlotBytes) || 268435456,
        default_ttl_secs: Number(dropTtlSecs) || 1800,
        listen_addr: storageDrop?.config.listen_addr || "127.0.0.1:0",
      });
    } finally {
      saving = null;
    }
  }

  let agentRows = $derived(
    agents.agents.map((agent) => {
      const checked = selectedIds.includes(agent.id);
      const unavailable = !agent.installed && agent.readiness === "unavailable";
      const showModeToggle = isBuiltinAgent(agent) && (checked || agent.installed);
      const executionMode: AgentExecutionMode =
        executionModes[agent.id] ??
        agent.execution_mode ??
        agents.agent_execution_modes?.[agent.id] ??
        "safe";
      return {
        agent,
        checked,
        unavailable,
        toggleDisabled: !agent.installed && !checked,
        showModeToggle,
        executionMode,
      };
    }),
  );

  let computeRows = $derived(
    compute.jobs.map((job) => ({
      job,
      isReadOnly: job.approval_policy === "read_only_controlled",
    })),
  );

  function peerCapabilities(peer: TrustedPeer): string[] {
    const caps: string[] = [];
    if (peer.surface_descriptor) caps.push(locale === "en" ? "Read-only folders" : "只读目录");
    if (peer.agent_surface?.selected_agents?.length) {
      caps.push(
        locale === "en"
          ? `Agents (${peer.agent_surface.selected_agents.length})`
          : `AI 助手 (${peer.agent_surface.selected_agents.length})`,
      );
    }
    if (peer.compute_surface?.jobs?.length) {
      caps.push(
        locale === "en"
          ? `Compute (${peer.compute_surface.jobs.length})`
          : `受控算力 (${peer.compute_surface.jobs.length})`,
      );
    }
    return caps;
  }

  function agentStatusText(agent: DiscoveredAgent): string {
    return agent.readiness === "unavailable" ? m.capAgentUnavailable : m.capAgentMissing;
  }

  function folderBasename(path: string): string {
    const clean = path.replace(/[\\/]+$/, "");
    const parts = clean.split(/[\\/]/);
    return parts[parts.length - 1] || path;
  }

  function revertAgents() {
    selectedIds = agents.agents.filter((a) => a.selected).map((a) => a.id);
    defaultAgent = agents.default_agent || "";
    workdir = agents.allowed_workdir || "";
    executionModes = snapshotExecutionModes(agents);
  }

  function revertSurfaces() {
    roots = [...(surfaces.surface_roots || [])];
    maxBytes = String(surfaces.max_output_bytes ?? 262144);
    timeoutMs = String(surfaces.timeout_ms ?? 15000);
  }

  async function toggleAgent(agentId: string, nextOn: boolean) {
    const nextIds = nextOn
      ? Array.from(new Set([...selectedIds, agentId]))
      : selectedIds.filter((id) => id !== agentId);
    const nextDefault = nextIds.includes(defaultAgent) ? defaultAgent : nextIds[0] || "";
    selectedIds = nextIds;
    defaultAgent = nextDefault;
    saving = "agents";
    try {
      await onSaveAgents(nextIds, nextDefault, workdir);
    } catch {
      revertAgents();
    } finally {
      saving = null;
    }
  }

  async function saveAgentConfig() {
    saving = "agents";
    try {
      await onSaveAgents(selectedIds, defaultAgent, workdir);
    } catch {
      revertAgents();
    } finally {
      saving = null;
    }
  }

  async function setAgentExecutionMode(agentId: string, nextMode: AgentExecutionMode) {
    if ((executionModes[agentId] ?? "safe") === nextMode) return;
    const nextModes: Record<string, AgentExecutionMode> = {
      ...executionModes,
      [agentId]: nextMode,
    };
    executionModes = nextModes;
    saving = "agents";
    try {
      await onSaveAgents(selectedIds, defaultAgent, workdir, nextModes);
    } catch {
      revertAgents();
    } finally {
      saving = null;
    }
  }

  async function addRoot() {
    const trimmed = newRoot.trim();
    if (!trimmed || roots.includes(trimmed)) return;
    const next = [...roots, trimmed];
    roots = next;
    newRoot = "";
    saving = "folders";
    try {
      await onSaveSurfaces(next, Number(maxBytes) || undefined, Number(timeoutMs) || undefined);
    } catch {
      revertSurfaces();
      newRoot = trimmed;
    } finally {
      saving = null;
    }
  }

  async function removeRoot(idx: number) {
    const next = roots.filter((_, i) => i !== idx);
    roots = next;
    saving = "folders";
    try {
      await onSaveSurfaces(next, Number(maxBytes) || undefined, Number(timeoutMs) || undefined);
    } catch {
      revertSurfaces();
    } finally {
      saving = null;
    }
  }

  async function saveQuota() {
    saving = "folders";
    try {
      await onSaveSurfaces(roots, Number(maxBytes) || undefined, Number(timeoutMs) || undefined);
    } catch {
      revertSurfaces();
    } finally {
      saving = null;
    }
  }

  async function handleRevokeCurrentPeer() {
    if (!selectedPeer) return;
    const targetOrg = selectedPeer.org_id;
    await onRevokePeer(targetOrg);
    activeSheet = null;
  }
</script>

<div class="canvas-scroll">
  <div class="access-canvas" aria-label={m.accessHeading}>
    <h1 class="sr-only">{m.accessHeading}</h1>

    <!-- Upper Zone: Three-Circle Peers, Scoped Invites & Doorbell -->
    <section class="zone" aria-label={m.accessDevicesTitle}>
      <div class="zone-head">
        <div>
          <h2 class="ts-title zone-title">{m.accessDevicesTitle}</h2>
          <p class="zone-sub">{m.accessDevicesSubtitle}</p>
        </div>
        <div class="zone-actions">
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="doorbell-toggle-panel-btn"
            onclick={() => (doorbellOpen = !doorbellOpen)}
          >
            <Icon name="bell" size={13} />
            <span>{m.devicesDoorbellBtn}</span>
          </button>
          <button
            type="button"
            class="btn btn-secondary btn-sm"
            data-testid="invite-friend-btn"
            onclick={() => {
              pairInitialCircle = "friend";
              onOpenPairModal();
            }}
          >
            <Icon name="plus" size={13} />
            <span>{m.devicesInviteFriendBtn}</span>
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            onclick={() => {
              pairInitialCircle = "self_device";
              onOpenPairModal();
            }}
          >
            <Icon name="plus" size={13} />
            <span>{m.devicesPairButton}</span>
          </button>
        </div>
      </div>

      <!-- Three-circle spring pill filter -->
      <div class="circle-tabs" role="tablist" aria-label={m.accessDevicesTitle} data-testid="circle-filter-tabs">
        {#each [
          { id: "all" as const, label: m.circleAll },
          { id: "self_device" as const, label: m.circleSelfDevice },
          { id: "friend" as const, label: m.circleFriend },
          { id: "guest" as const, label: m.circleGuest },
        ] as tab (tab.id)}
          <button
            type="button"
            role="tab"
            aria-selected={circleFilter === tab.id}
            class={["ctab", circleFilter === tab.id && "active"]}
            onclick={() => (circleFilter = tab.id)}
          >
            {tab.label}
          </button>
        {/each}
      </div>

      <!-- Collapsible Public Agent Card & Doorbell Settings -->
      <Collapsible open={doorbellOpen}>
        <div class="panel-card doorbell-panel" data-testid="doorbell-panel">
          <label class="toggle-line">
            <input type="checkbox" bind:checked={doorbellEnabled} />
            <span>{m.doorbellEnabledLabel}</span>
          </label>
          <label class="field-col">
            <span>{m.doorbellRelayHintLabel}</span>
            <input bind:value={doorbellRelayHint} placeholder="wss://relay.example.com" class="field mono" />
          </label>
          <button
            type="button"
            class="btn btn-sm btn-primary"
            disabled={saving === "doorbell"}
            onclick={() => void saveDoorbellSettings()}
          >
            {m.doorbellSaveBtn}
          </button>
          {#if doorbell?.public_card}
            <div class="field-col">
              <span>{m.doorbellPublicCardTitle}</span>
              <pre class="code-block" data-selectable="true">{JSON.stringify(doorbell.public_card, null, 2)}</pre>
            </div>
          {/if}
          {#if doorbell && doorbell.blocked_peers.length > 0}
            <div class="field-col">
              <span>{m.doorbellBlockedTitle} ({doorbell.blocked_peers.length})</span>
              {#each doorbell.blocked_peers as b (b.key_fingerprint)}
                <div class="pairing-row">
                  <span class="mono">{b.org_id} · {b.key_fingerprint.slice(0, 16)}…</span>
                  <button
                    type="button"
                    class="btn btn-sm btn-ghost"
                    onclick={() => void saveDoorbellSettings(b.key_fingerprint)}
                  >
                    {m.doorbellUnblockBtn}
                  </button>
                </div>
              {/each}
            </div>
          {/if}
        </div>
      </Collapsible>

      <div class="panel-card sheen-surface" {@attach pointerSurface}>
        {#if peerRows.length === 0}
          <div class="empty-card-body">
            <p class="empty-title">{m.devicesEmptyTitle}</p>
            <p class="empty-desc">{m.devicesEmptyBody}</p>
          </div>
        {:else}
          {#each peerRows as entry (entry.peer.org_id)}
            <button
              type="button"
              class="list-row clickable"
              onclick={() => {
                activeSheet = { kind: "peer", orgId: entry.peer.org_id };
              }}
            >
              <div class="row-primary">
                <span class={["dot", entry.peer.online === true ? "dot-ok" : "dot-muted"]}></span>
                <span class="row-title truncate">{formatPeerDisplayName(entry.peer, locale)}</span>
                <span class="micro-tag">{circleLabel(entry.circle)}</span>
                <span class="row-caps truncate">{entry.capsText}</span>
              </div>

              <div class="row-trailing">
                <span class="row-state">
                  {entry.peer.online === true
                    ? m.devicesStateOnline
                    : entry.peer.online === false
                      ? m.devicesStateOffline
                      : m.devicesStateTrusted}
                </span>
                <span class="row-arrow" aria-hidden="true">
                  <Icon name="arrow-right" size={12} />
                </span>
              </div>
            </button>
          {/each}
        {/if}
      </div>

      {#if pendingPairings.length > 0}
        <div class="pending-pairings">
          <h3 class="sub-label">{m.devicesPendingPairings} ({pendingPairings.length})</h3>
          <div class="pairing-list">
            {#each pendingPairings as item (item.pairing_id)}
              <div class="pairing-row">
                <span class="mono">{item.pairing_id}</span>
                <span class="pairing-exp nums">{formatFutureExpiry(item.expires_at, locale)}</span>
                <button
                  type="button"
                  class="btn btn-sm btn-ghost"
                  onclick={() => void onRevokePairing(item.pairing_id)}
                >
                  {m.devicesVoidPairing}
                </button>
              </div>
            {/each}
          </div>
        </div>
      {/if}
    </section>

    <!-- Lower Zone: Local Capability Boundaries -->
    <section class="zone" aria-label={m.accessCapsTitle}>
      <div class="zone-head">
        <div>
          <h2 class="ts-title zone-title">{m.accessCapsTitle}</h2>
          <p class="zone-sub">{m.accessCapsSubtitle}</p>
        </div>
        {#if saving}
          <span class="saving-note">{m.capSaving}</span>
        {/if}
      </div>

      <!-- Group 1: Local AI Agents -->
      <div class="panel-card sheen-surface" {@attach pointerSurface}>
        <div class="group-head">
          <span class="group-title">{m.capGroupAgents}</span>
          <span class="policy-tag">{m.capPolicyApproval}</span>
        </div>

        {#if agentRows.length === 0}
          <div class="empty-line">{m.capNoAgents}</div>
        {:else}
          {#each agentRows as entry (entry.agent.id)}
            <div class="list-row agent-list-row">
              <div class="agent-info">
                <div class="agent-title-line">
                  <span class="row-title truncate">{entry.agent.display_name || entry.agent.id}</span>
                  {#if defaultAgent === entry.agent.id && entry.checked}
                    <span class="micro-tag">{m.capDefaultTag}</span>
                  {/if}
                  {#if formatAgentVersion(entry.agent.version)}
                    <span class="row-meta mono">{formatAgentVersion(entry.agent.version)}</span>
                  {/if}
                  {#if !entry.agent.installed}
                    <span class={["micro-tag", entry.unavailable && "warn"]}>
                      {agentStatusText(entry.agent)}
                    </span>
                  {/if}
                </div>
                {#if entry.unavailable}
                  <div class="row-warn-hint">{m.capAgentUnavailableHint}</div>
                {/if}
              </div>

              <div class="agent-row-controls">
                {#if entry.showModeToggle}
                  <Tooltip text={m.tooltipAgentExecMode} placement="top">
                    <div
                      class="exec-mode-seg"
                      role="group"
                      aria-label={`${entry.agent.display_name || entry.agent.id} ${m.capAgentModeGroupLabel}`}
                      data-testid={`agent-mode-toggle-${entry.agent.id}`}
                    >
                      <button
                        type="button"
                        class={["exec-mode-btn", entry.executionMode === "safe" && "active"]}
                        aria-pressed={entry.executionMode === "safe"}
                        disabled={saving === "agents"}
                        onclick={() => void setAgentExecutionMode(entry.agent.id, "safe")}
                      >
                        {m.capAgentModeSafe}
                      </button>
                      <button
                        type="button"
                        class={[
                          "exec-mode-btn",
                          entry.executionMode === "auto_tools" && "active auto-tools",
                        ]}
                        aria-pressed={entry.executionMode === "auto_tools"}
                        disabled={saving === "agents"}
                        onclick={() => void setAgentExecutionMode(entry.agent.id, "auto_tools")}
                      >
                        {m.capAgentModeAutoTools}
                      </button>
                    </div>
                  </Tooltip>
                {/if}

                <Tooltip
                  text={entry.unavailable ? m.capAgentUnavailableHint : ""}
                  placement="left"
                  disabled={!entry.unavailable}
                >
                  <button
                    type="button"
                    role="switch"
                    aria-checked={entry.checked}
                    aria-label={entry.agent.display_name || entry.agent.id}
                    disabled={entry.toggleDisabled}
                    class="switch"
                    onclick={() => void toggleAgent(entry.agent.id, !entry.checked)}
                  >
                    <span class="switch-thumb"></span>
                  </button>
                </Tooltip>
              </div>
            </div>
          {/each}
        {/if}

        <div class="inline-config-block">
          <div class="config-grid">
            <label class="field-col flex-1">
              <span>{m.capWorkdirLabel}</span>
              <input
                bind:value={workdir}
                placeholder={m.capWorkdirPlaceholder}
                class="field mono"
              />
            </label>

            {#if selectedIds.length > 1}
              <label class="field-col default-select-col">
                <span>{m.capDefaultAgentLabel}</span>
                <select bind:value={defaultAgent} class="field">
                  {#each selectedIds as id}
                    <option value={id}>
                      {agents.agents.find((a) => a.id === id)?.display_name || id}
                    </option>
                  {/each}
                </select>
              </label>
            {/if}
          </div>

          {#if agentsDirty}
            <div class="draft-bar">
              <span class="draft-note">{m.capDraftUnsaved}</span>
              <div class="draft-actions">
                <button type="button" class="btn btn-sm btn-secondary" onclick={revertAgents}>
                  {m.capResetDraft}
                </button>
                <button
                  type="button"
                  class="btn btn-sm btn-primary"
                  disabled={saving === "agents"}
                  onclick={() => void saveAgentConfig()}
                >
                  {m.capApplyChanges}
                </button>
              </div>
            </div>
          {/if}
        </div>
      </div>

      <!-- Group 2: Read-Only Shared Folders -->
      <div class="panel-card sheen-surface" {@attach pointerSurface}>
        <div class="group-head">
          <span class="group-title">{m.capGroupFolders}</span>
          <div class="group-head-right">
            <span class="worker-meta">
              <span class={["dot", surfaces.worker_available ? "dot-ok" : "dot-muted"]}></span>
              <span>{surfaces.worker_available ? m.capWorkerReady : m.capWorkerMissing}</span>
            </span>
            <span class="policy-tag ok">{m.capPolicyReadOnly}</span>
          </div>
        </div>

        <div class="add-folder-row">
          <input
            bind:value={newRoot}
            placeholder={m.capAddFolderPlaceholder}
            class="field mono"
            onkeydown={(e) => {
              if (e.key === "Enter") void addRoot();
            }}
          />
          <button type="button" class="btn btn-secondary" onclick={() => void addRoot()}>
            <Icon name="plus" size={13} />
            <span>{m.capAddFolderBtn}</span>
          </button>
        </div>

        {#if roots.length === 0}
          <div class="empty-line">{m.capNoFolders}</div>
        {:else}
          {#if roots.length > 1}
            <div class="multi-folder-hint">{m.capFoldersMultiHint}</div>
          {/if}
          {#each roots as root, idx (root)}
            <div class="list-row">
              <div class="row-primary">
                {#if roots.length > 1}
                  <Tooltip text={m.tooltipFolderAlias} placement="top">
                    <span class="micro-tag">{folderBasename(root)}</span>
                  </Tooltip>
                {/if}
                <span class="mono truncate row-path" data-selectable="true">{root}</span>
              </div>
              <button
                type="button"
                class="btn btn-sm btn-ghost"
                aria-label={`${m.capRemoveFolder} ${root}`}
                onclick={() => void removeRoot(idx)}
              >
                <Icon name="trash" size={13} />
              </button>
            </div>
          {/each}
        {/if}

        <div class="inline-config-block">
          <button
            type="button"
            class="tech-toggle"
            aria-expanded={showQuotaAdvanced}
            onclick={() => (showQuotaAdvanced = !showQuotaAdvanced)}
          >
            <span>{m.capQuotaAdvancedToggle}</span>
            <span class={["chev", showQuotaAdvanced && "open"]}>
              <Icon name="chevron" size={12} />
            </span>
          </button>

          <Collapsible open={showQuotaAdvanced}>
            <div class="quota-panel">
              <div class="config-grid">
                <label class="field-col flex-1">
                  <span>{m.capMaxBytesLabel}</span>
                  <input type="number" bind:value={maxBytes} class="field mono" />
                </label>
                <label class="field-col flex-1">
                  <span>{m.capTimeoutLabel}</span>
                  <input type="number" bind:value={timeoutMs} class="field mono" />
                </label>
              </div>

              {#if quotaDirty}
                <div class="draft-bar">
                  <span class="draft-note">{m.capDraftUnsaved}</span>
                  <div class="draft-actions">
                    <button type="button" class="btn btn-sm btn-secondary" onclick={revertSurfaces}>
                      {m.capResetDraft}
                    </button>
                    <button
                      type="button"
                      class="btn btn-sm btn-primary"
                      disabled={saving === "folders"}
                      onclick={() => void saveQuota()}
                    >
                      {m.capApplyChanges}
                    </button>
                  </div>
                </div>
              {/if}
            </div>
          </Collapsible>
        </div>
      </div>

      <!-- Group 3: Controlled Compute Templates -->
      <div class="panel-card sheen-surface" {@attach pointerSurface}>
        <div class="group-head">
          <span class="group-title">{m.capGroupCompute}</span>
          <span class="policy-tag">
            {compute.active_on_node
              ? m.capComputeMounted
              : compute.configured
                ? m.capComputeRegistered
                : m.capComputeEmpty}
          </span>
        </div>

        {#if computeRows.length === 0}
          <div class="empty-line">{m.capNoCompute}</div>
        {:else}
          {#each computeRows as entry (entry.job.id)}
            <button
              type="button"
              class="list-row clickable"
              onclick={() => {
                activeSheet = { kind: "compute", jobId: entry.job.id };
              }}
            >
              <div class="row-primary">
                <Icon name="cpu" size={14} />
                <span class="row-title mono">{entry.job.id}</span>
                <span class="row-meta">{entry.job.device_label || entry.job.device}</span>
              </div>
              <div class="row-trailing">
                <span class={["policy-tag", entry.isReadOnly && "ok"]}>
                  {entry.isReadOnly ? m.capPolicyReadOnly : m.capPolicyApproval}
                </span>
                <span class="row-arrow" aria-hidden="true">
                  <Icon name="arrow-right" size={12} />
                </span>
              </div>
            </button>
          {/each}
        {/if}
      </div>
      <!-- Group 4: Universal Controlled Agent Surface + Local Egress Policy Proxy -->
      <div class="panel-card sheen-surface" {@attach pointerSurface} data-testid="controlled-agents-panel">
        <div class="group-head">
          <span class="group-title">{m.capGroupControlledAgents}</span>
          <span class="policy-tag ok proxy-badge">
            <Icon name="shield" size={12} />
            <span>{m.capControlledProxyBadge}</span>
          </span>
        </div>

        {#if !controlledAgents?.profiles || controlledAgents.profiles.length === 0}
          <div class="empty-line">{m.capControlledNoProfiles}</div>
        {:else}
          {#each controlledAgents.profiles as prof (prof.id)}
            <div class="list-row">
              <div class="row-primary">
                <span class="row-title mono">{prof.id}</span>
                <span class="micro-tag">{prof.agent_id}</span>
                <span class="row-caps truncate mono">
                  {(prof.allowed_domains ?? []).length > 0 ? (prof.allowed_domains ?? []).join(", ") : "deny-all"}
                </span>
              </div>
              <span class="policy-tag">
                {prof.require_approval ? m.capPolicyApproval : m.capPolicyReadOnly}
              </span>
            </div>
          {/each}
        {/if}

        <div class="inline-config-block">
          <div class="config-grid">
            <input bind:value={ctrlProfileId} placeholder={m.capControlledProfileIdPlaceholder} class="field mono flex-1" />
            <input bind:value={ctrlWorkdir} placeholder={m.capControlledWorkdirPlaceholder} class="field mono flex-1" />
          </div>
          <div class="config-grid">
            <input bind:value={ctrlIsoDir} placeholder={m.capControlledIsoDirPlaceholder} class="field mono flex-1" />
            <input bind:value={ctrlDomainsText} placeholder={m.capControlledDomainsPlaceholder} class="field mono flex-1" />
          </div>
          <div class="surface-save-row">
            <label class="toggle-line">
              <input type="checkbox" bind:checked={ctrlRequireApproval} />
              <span>{m.capControlledRequireApproval}</span>
            </label>
            <button
              type="button"
              class="btn btn-sm btn-primary"
              data-testid="save-controlled-profile-btn"
              disabled={saving === "controlled"}
              onclick={() => void addControlledProfile()}
            >
              {m.capControlledAddProfileBtn}
            </button>
          </div>
        </div>
      </div>

      <!-- Group 5: High-Speed Transfer Surface -->
      <div class="panel-card sheen-surface" {@attach pointerSurface} data-testid="transfer-surface-panel">
        <div class="group-head">
          <span class="group-title">{m.capGroupTransfer}</span>
          <span class={["policy-tag", transferEnabled && "ok"]}>
            {transferEnabled ? m.capComputeMounted : m.capComputeEmpty}
          </span>
        </div>
        <div class="inline-config-block">
          <label class="toggle-line">
            <input type="checkbox" bind:checked={transferEnabled} />
            <span>{m.capTransferEnableLabel}</span>
          </label>
          <div class="config-grid">
            <label class="field-col flex-1">
              <span>{m.capTransferMaxBytesLabel}</span>
              <input type="number" bind:value={transferMaxBytes} class="field mono" />
            </label>
            <label class="field-col flex-1">
              <span>{m.capTransferConcurrencyLabel}</span>
              <input type="number" bind:value={transferConcurrency} class="field mono" />
            </label>
            <label class="field-col flex-1">
              <span>{m.capTransferTimeoutLabel}</span>
              <input type="number" bind:value={transferTimeoutMs} class="field mono" />
            </label>
          </div>
          <div class="surface-save-row">
            <span></span>
            <button
              type="button"
              class="btn btn-sm btn-primary"
              data-testid="save-transfer-btn"
              disabled={saving === "transfer"}
              onclick={() => void saveTransferSettings()}
            >
              {m.capApplyChanges}
            </button>
          </div>
        </div>
      </div>

      <!-- Group 6: Local Isolated Storage Drop Surface -->
      <div class="panel-card sheen-surface" {@attach pointerSurface} data-testid="storage-drop-panel">
        <div class="group-head">
          <span class="group-title">{m.capGroupStorageDrop}</span>
          <span class={["policy-tag", dropEnabled && "ok"]}>
            {dropEnabled ? m.capComputeMounted : m.capComputeEmpty}
          </span>
        </div>
        <div class="inline-config-block">
          <label class="toggle-line">
            <input type="checkbox" bind:checked={dropEnabled} />
            <span>{m.capDropEnableLabel}</span>
          </label>
          <label class="field-col">
            <span>{m.capDropRootLabel}</span>
            <input bind:value={dropRootDir} placeholder="/path/to/isolated-drop-dir" class="field mono" />
          </label>
          <div class="config-grid">
            <label class="field-col flex-1">
              <span>{m.capDropTotalBytesLabel}</span>
              <input type="number" bind:value={dropTotalBytes} class="field mono" />
            </label>
            <label class="field-col flex-1">
              <span>{m.capDropSlotBytesLabel}</span>
              <input type="number" bind:value={dropSlotBytes} class="field mono" />
            </label>
            <label class="field-col flex-1">
              <span>{m.capDropTtlLabel}</span>
              <input type="number" bind:value={dropTtlSecs} class="field mono" />
            </label>
          </div>
          <div class="surface-save-row">
            <span></span>
            <button
              type="button"
              class="btn btn-sm btn-primary"
              data-testid="save-drop-btn"
              disabled={saving === "drop"}
              onclick={() => void saveStorageDropSettings()}
            >
              {m.capApplyChanges}
            </button>
          </div>
        </div>
      </div>
    </section>
  </div>
</div>

<!-- Slide-over DetailSheet for Device or Compute Template -->
<DetailSheet
  open={selectedPeer !== null || selectedJob !== null}
  title={selectedPeer ? m.deviceDetailTitle : m.capComputeDetailTitle}
  closeLabel={m.sheetClose}
  onClose={() => (activeSheet = null)}
>
  {#if selectedPeer}
    <PeerDetailContent
      peer={selectedPeer}
      {locale}
      {m}
      onUpdatePolicy={onUpdatePeerPolicy}
    />
  {:else if selectedJob}
    <ComputeDetailContent job={selectedJob} {m} />
  {/if}

  {#snippet footer()}
    {#if selectedPeer}
      <button
        type="button"
        class="btn btn-danger-outline btn-lg"
        onclick={() => void handleRevokeCurrentPeer()}
      >
        {m.devicesRevoke}
      </button>
    {/if}
  {/snippet}
</DetailSheet>

<!-- Centered Frosted Pairing Modal -->
<PairingModal
  open={pairModalOpen}
  initialCircle={pairInitialCircle}
  {m}
  {localOrgId}
  {localFingerprint}
  {relayUrl}
  onClose={onClosePairModal}
  {onCreatePairing}
  {onStartPairing}
  {onPollPairing}
  {onConfirmPairing}
  {onLookupPairing}
  {onRespondPairing}
  {onAcceptPairing}
/>

<style>
  .canvas-scroll {
    height: 100%;
    overflow-y: auto;
    scrollbar-gutter: stable;
  }

  .access-canvas {
    max-width: 860px;
    margin: 0 auto;
    padding: 32px 28px 44px;
    display: flex;
    flex-direction: column;
    gap: 32px;
  }

  .zone {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .zone-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-4);
    padding: 0 2px;
    flex-wrap: wrap;
  }

  .zone-actions {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .circle-tabs {
    display: inline-flex;
    align-self: flex-start;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
    gap: 2px;
  }

  .ctab {
    height: 26px;
    padding: 0 11px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    color: var(--muted);
    transition: background-color 160ms var(--ease-spring-snappy), color 140ms var(--ease-out-quint);
  }

  .ctab.active {
    background: var(--surface);
    color: var(--ink);
    font-weight: var(--weight-medium);
    box-shadow: var(--shadow-active-nav);
  }

  .doorbell-panel {
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .toggle-line {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-sub);
    color: var(--ink);
  }

  .proxy-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .surface-save-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-top: 8px;
  }

  .zone-title {
    margin: 0;
    font-size: 16px;
    color: var(--ink);
  }

  .zone-sub {
    margin: 3px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .saving-note {
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .panel-card {
    border-radius: 14px;
    background: var(--surface);
    box-shadow: var(--shadow-card);
    overflow: hidden;
  }

  .group-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 12px 16px;
    border-bottom: 1px solid var(--line);
    background: var(--surface-subtle);
  }

  .group-title {
    font-size: var(--text-body);
    font-weight: var(--weight-title);
    color: var(--ink);
  }

  .group-head-right {
    display: inline-flex;
    align-items: center;
    gap: 12px;
  }

  .worker-meta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .policy-tag {
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--muted);
  }

  .policy-tag.ok {
    color: var(--ok);
  }

  .list-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    min-height: 44px;
    width: 100%;
    padding: 8px 16px;
    border-bottom: 1px solid var(--line-soft);
    text-align: left;
    transition: background-color 140ms var(--ease-out-quint);
  }

  .list-row:last-child {
    border-bottom: 0;
  }

  .list-row.clickable:hover {
    background: var(--hover);
  }

  .row-primary {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
    flex: 1;
  }

  .row-title {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
    min-width: 0;
  }

  .row-caps {
    font-size: var(--text-sub);
    color: var(--muted);
    min-width: 0;
  }

  .row-meta {
    font-size: var(--text-meta);
    color: var(--faint);
    white-space: nowrap;
  }

  .row-path {
    font-size: var(--text-sub);
    color: var(--ink);
    min-width: 0;
  }

  .row-trailing {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    flex: none;
  }

  .row-state {
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .row-arrow {
    display: inline-flex;
    align-items: center;
    color: var(--faint);
    transition: transform 160ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .list-row.clickable:hover .row-arrow {
    color: var(--ink-2);
    transform: translateX(2px);
  }

  .agent-list-row {
    flex-wrap: wrap;
    row-gap: 8px;
  }

  .agent-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    flex: 1;
    min-width: 0;
  }

  .agent-row-controls {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    flex: none;
    margin-left: auto;
    max-width: 100%;
  }

  .exec-mode-seg {
    display: inline-flex;
    align-items: center;
    padding: 2px;
    border-radius: var(--radius-sm);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
    gap: 2px;
    flex: none;
  }

  .exec-mode-btn {
    height: 22px;
    padding: 0 8px;
    border-radius: calc(var(--radius-sm) - 2px);
    font-size: var(--text-meta);
    line-height: 1;
    color: var(--muted);
    white-space: nowrap;
    transition:
      background-color 150ms var(--ease-spring-snappy),
      color 140ms var(--ease-out-quint),
      box-shadow 140ms var(--ease-out-quint);
  }

  .exec-mode-btn:hover:not(:disabled):not(.active) {
    color: var(--ink-2);
  }

  .exec-mode-btn.active {
    background: var(--surface);
    color: var(--ink);
    font-weight: var(--weight-medium);
    box-shadow: var(--shadow-active-nav);
  }

  .exec-mode-btn.active.auto-tools {
    background: var(--warn-soft);
    color: var(--warn);
    box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--warn) 32%, transparent);
  }

  .exec-mode-btn:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .agent-title-line {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
    min-width: 0;
  }

  .row-warn-hint {
    font-size: var(--text-meta);
    color: var(--warn);
  }

  .micro-tag {
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--muted);
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    background: var(--rail);
    white-space: nowrap;
    cursor: default;
  }

  .micro-tag.warn {
    color: var(--warn);
    background: var(--warn-soft);
  }

  .empty-card-body {
    padding: 22px 18px;
  }

  .empty-title {
    margin: 0;
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .empty-desc {
    margin: 4px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .empty-line {
    padding: 14px 16px;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .pending-pairings {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 2px;
  }

  .sub-label {
    margin: 0;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
  }

  .pairing-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .pairing-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    font-size: var(--text-sub);
  }

  .pairing-exp {
    color: var(--muted);
  }

  .add-folder-row {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    padding: 12px 16px;
    border-bottom: 1px solid var(--line-soft);
  }

  .multi-folder-hint {
    padding: 8px 16px 4px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .inline-config-block {
    padding: 12px 16px 14px;
    border-top: 1px solid var(--line);
    background: var(--surface-subtle);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .config-grid {
    display: flex;
    gap: 12px;
    align-items: flex-end;
    flex-wrap: wrap;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .default-select-col {
    min-width: 170px;
  }

  .flex-1 {
    flex: 1;
    min-width: 220px;
  }

  .quota-panel {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding-top: 6px;
  }

  .draft-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-card);
  }

  .draft-note {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--warn);
  }

  .draft-actions {
    display: inline-flex;
    gap: 6px;
  }

  .tech-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    line-height: 1;
    color: var(--muted);
    align-self: flex-start;
    transition: color 140ms var(--ease-out-quint);
  }

  .tech-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    align-items: center;
    transition: transform 200ms var(--ease-out-quart);
  }

  .chev.open {
    transform: rotate(180deg);
  }

  .truncate {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
</style>
