<script lang="ts">
  import AuditDetailContent from "./AuditDetailContent.svelte";
  import Collapsible from "./Collapsible.svelte";
  import ComputeDetailContent from "./ComputeDetailContent.svelte";
  import DetailSheet from "./DetailSheet.svelte";
  import Icon from "./Icon.svelte";
  import OverviewCard from "./OverviewCard.svelte";
  import PeerDetailContent from "./PeerDetailContent.svelte";
  import Tooltip from "./Tooltip.svelte";
  import {
    OVERVIEW_CARD_REGISTRY,
    getCardDefinition,
    loadCardLayout,
    moveVisibleCard,
    reorderCard,
    resetCardLayout,
    saveCardLayout,
    toggleCardSpan,
    toggleCardVisible,
    type OverviewCardId,
    type OverviewCardLayoutItem,
  } from "../lib/cards";
  import {
    formatAgentVersion,
    formatApprovalView,
    formatBytes,
    formatClockTime,
    formatCountdown,
    formatFutureExpiry,
    formatPeerDisplayName,
    formatRelayHost,
    formatSpeed,
    humanizeAuditRow,
    inferRelayMode,
  } from "../lib/humanize";
  import { magneticPull, pointerSurface } from "../lib/pointer";
  import type { Messages } from "../lib/i18n";
  import type {
    AgentsResponse,
    AppLocale,
    AsyncJobRecord,
    AuditEventRow,
    AuditResponse,
    ComputeJobSummary,
    ComputeResponse,
    NodeStatusResponse,
    PeerPolicy,
    PendingApproval,
    PendingKnock,
    SseConnectionState,
    StartupMode,
    SurfacesResponse,
    TrustCircle,
    TrustedPeer,
  } from "../types/a2a";

  interface Props {
    status: NodeStatusResponse;
    nodeLabel: string;
    approvals: PendingApproval[];
    approvalSyncedAtMs: number;
    peers: TrustedPeer[];
    knocks?: PendingKnock[];
    jobs?: AsyncJobRecord[];
    agents: AgentsResponse;
    surfaces: SurfacesResponse;
    compute: ComputeResponse;
    audit: AuditResponse;
    auditPulseSeq: number;
    sseState: SseConnectionState;
    relayUrl?: string;
    managedRelayRunning?: boolean;
    configuredRelayMode?: StartupMode;
    locale: AppLocale;
    busyKill: boolean;
    shortcutsDisabled: boolean;
    m: Messages;
    onDecide: (approvalId: string, decision: "allow_once" | "deny") => Promise<void>;
    onDecideKnock?: (
      knockId: string,
      action: "reject" | "block" | "allow_guest_once" | "promote_friend",
      knock: PendingKnock,
    ) => Promise<void>;
    onCancelJob?: (jobId: string) => Promise<void>;
    onUpdatePeerPolicy?: (payload: {
      org_id: string;
      circle: TrustCircle;
      label?: string;
      policy?: PeerPolicy;
    }) => Promise<void>;
    onDismissExpired: (approvalId: string) => void;
    onResumeNode: () => Promise<void>;
    onReloadAudit?: () => Promise<void>;
    onSaveAgents: (selectedIds: string[], defaultAgent: string, workdir: string) => Promise<void>;
    onRevokePeer: (orgId: string) => Promise<void>;
    onOpenPairModal: () => void;
    onOpenAccess: () => void;
    onOpenAudit: () => void;
  }

  let {
    status,
    nodeLabel,
    approvals,
    approvalSyncedAtMs,
    peers,
    knocks = [],
    jobs = [],
    agents,
    surfaces,
    compute,
    audit,
    auditPulseSeq,
    sseState,
    relayUrl,
    managedRelayRunning = false,
    configuredRelayMode,
    locale,
    busyKill,
    shortcutsDisabled,
    m,
    onDecide,
    onDecideKnock,
    onCancelJob,
    onUpdatePeerPolicy,
    onDismissExpired,
    onResumeNode,
    onReloadAudit,
    onSaveAgents,
    onRevokePeer,
    onOpenPairModal,
    onOpenAccess,
    onOpenAudit,
  }: Props = $props();

  const TRACK_ROW_H = 48;
  const TRACK_GAP = 8;

  let selectedApprovalId = $state<string | null>(null);
  let showTechPayload = $state(false);
  let submittingId = $state<string | null>(null);
  let submitError = $state<string | null>(null);
  let nowMs = $state(Date.now());
  let selectedAuditSeq = $state<number | null>(null);
  let selectedPeerOrgId = $state<string | null>(null);
  let selectedComputeJobId = $state<string | null>(null);
  let togglingAgentId = $state<string | null>(null);
  let verifyingAudit = $state(false);

  // Multi-device topology & Fleet Matrix state
  let hoveredTrackId = $state<string | null>(null);
  let fleetOpen = $state(false);
  let fleetQuery = $state("");
  let fleetFilter = $state<"all" | "online">("all");

  // Modular Spatial Card Deck state (persisted to localStorage)
  let cardLayout = $state<OverviewCardLayoutItem[]>(loadCardLayout());
  let deckEditing = $state(false);
  let draggingCardId = $state<OverviewCardId | null>(null);
  let dragOverCardId = $state<OverviewCardId | null>(null);

  let killActive = $derived(status.kill_switch.active);
  let relayMode = $derived(inferRelayMode(relayUrl, managedRelayRunning, configuredRelayMode));
  let relayHost = $derived(formatRelayHost(relayUrl));

  let enabledCapCount = $derived(
    agents.agents.filter((a) => a.selected).length +
      surfaces.surface_roots.length +
      compute.jobs.length,
  );

  // Sort online peers first so 5+ cluster view prioritizes active machines
  let sortedPeers = $derived.by(() =>
    [...peers].sort((a, b) => Number(b.online === true) - Number(a.online === true)),
  );

  let hasCluster = $derived(sortedPeers.length >= 5);
  let visiblePeers = $derived(hasCluster ? sortedPeers.slice(0, 3) : sortedPeers);
  let visiblePeerIds = $derived(new Set(visiblePeers.map((p) => p.org_id)));
  let clusterOverflowCount = $derived(hasCluster ? sortedPeers.length - 3 : 0);

  let trackCount = $derived(
    sortedPeers.length === 0 ? 1 : hasCluster ? 4 : visiblePeers.length,
  );

  let stageHeight = $derived(
    trackCount <= 1 ? 64 : trackCount * TRACK_ROW_H + (trackCount - 1) * TRACK_GAP,
  );

  let stageCenterY = $derived(stageHeight / 2);

  let eyebrowSummary = $derived.by(() => {
    const devUnit =
      peers.length === 1 ? m.topoTrustedDeviceSingular : m.topoTrustedDevicesUnit;
    const capPrefix = m.topoLocalCapsPrefix ? `${m.topoLocalCapsPrefix} ` : "";
    return `${peers.length} ${devUnit} · ${capPrefix}${enabledCapCount} ${m.topoLocalCapsSuffix}`;
  });

  let localSubtitle = $derived.by(() => {
    const prefix = m.topoLocalCapsPrefix ? `${m.topoLocalCapsPrefix} ` : "";
    return `${prefix}${enabledCapCount} ${m.topoLocalCapsSuffix}`;
  });

  let channelLabel = $derived.by(() => {
    if (killActive) return m.topoChannelPaused;
    return relayMode === "local_quickstart" ? m.topoChannelLocal : m.topoChannelCross;
  });

  let channelTone = $derived.by(() => {
    if (killActive || sseState === "unauthorized") return "danger" as const;
    if (sseState === "reconnecting") return "warn" as const;
    return "ok" as const;
  });

  function trackCenterY(index: number): number {
    if (trackCount <= 1) return stageCenterY;
    return index * (TRACK_ROW_H + TRACK_GAP) + TRACK_ROW_H / 2;
  }

  function bezierToHub(startY: number): string {
    const cy = stageCenterY;
    return `M 2 ${startY} C 76 ${startY}, 102 ${cy}, 180 ${cy}`;
  }

  function peerCapCount(peer: TrustedPeer): number {
    let count = 0;
    if (peer.surface_descriptor) count += 1;
    count += peer.agent_surface?.selected_agents?.length ?? 0;
    count += peer.compute_surface?.jobs?.length ?? 0;
    return count;
  }

  function peerCapMeta(peer: TrustedPeer): string {
    const count = peerCapCount(peer);
    if (count > 0) return `${count} ${m.topoNodeCapsUnit}`;
    return m.topoNodeNoCaps;
  }

  let peerTracks = $derived(
    visiblePeers.map((peer, idx) => {
      const y = trackCenterY(idx);
      const isActive = hoveredTrackId === peer.org_id;
      const isDimmed = hoveredTrackId !== null && !isActive;
      return {
        peer,
        y,
        path: bezierToHub(y),
        name: formatPeerDisplayName(peer, locale),
        capMeta: peerCapMeta(peer),
        isActive,
        isDimmed,
      };
    }),
  );

  let isClusterLit = $derived(hoveredTrackId === "__cluster__" || fleetOpen);
  let isClusterDimmed = $derived(hoveredTrackId !== null && hoveredTrackId !== "__cluster__");

  let clusterTrackY = $derived(trackCenterY(3));
  let clusterPaths = $derived(
    hasCluster
      ? [
          bezierToHub(clusterTrackY - 5),
          bezierToHub(clusterTrackY),
          bezierToHub(clusterTrackY + 5),
        ]
      : [],
  );

  let filteredFleetPeers = $derived.by(() => {
    const q = fleetQuery.trim().toLowerCase();
    return sortedPeers.filter((peer) => {
      if (fleetFilter === "online" && peer.online !== true) return false;
      if (!q) return true;
      const hay = `${formatPeerDisplayName(peer, locale)} ${peer.org_id} ${peer.principal_id || ""}`
        .toLowerCase();
      return hay.includes(q);
    });
  });

  // Visible modular cards in user-defined order
  let visibleCards = $derived(cardLayout.filter((item) => item.visible));

  let visibleCardMap = $derived(
    new Map<OverviewCardId, boolean>(cardLayout.map((item) => [item.id, item.visible])),
  );

  let libraryEntries = $derived(
    OVERVIEW_CARD_REGISTRY.map((def) => ({
      def,
      isVisible: visibleCardMap.get(def.id) ?? def.defaultVisible,
    })),
  );

  let visibleCardEntries = $derived(
    visibleCards.map((item) => ({
      item,
      def: getCardDefinition(item.id),
    })),
  );

  // Real-data audit tone distribution for the 3px architectural micro-bar in activity-pulse
  let auditStats = $derived.by(() => {
    let ok = 0;
    let blocked = 0;
    let control = 0;
    for (const row of audit.events) {
      const h = humanizeAuditRow(row, locale);
      if (h.tone === "ok") ok += 1;
      else if (h.tone === "danger") blocked += 1;
      else control += 1;
    }
    const total = ok + blocked + control;
    return {
      ok,
      blocked,
      control,
      total,
      okPct: total > 0 ? (ok / total) * 100 : 0,
      blockedPct: total > 0 ? (blocked / total) * 100 : 0,
      controlPct: total > 0 ? (control / total) * 100 : 0,
    };
  });

  let onlinePeersCount = $derived(peers.filter((p) => p.online === true).length);
  let selectedAgentsCount = $derived(agents.agents.filter((a) => a.selected).length);
  let activeJobs = $derived(
    jobs.filter((j) =>
      j.state === "queued" ||
      j.state === "waiting_approval" ||
      j.state === "running" ||
      j.state === "verifying",
    ),
  );

  function peerCircle(peer: TrustedPeer): TrustCircle {
    return peer.metadata?.circle ?? "self_device";
  }

  function peerCircleBadge(peer: TrustedPeer): string | null {
    const c = peerCircle(peer);
    if (c === "friend") return m.circleFriend;
    if (c === "guest") {
      const exp = peer.metadata?.policy?.expires_at;
      return exp ? `${m.circleGuest} · ${formatFutureExpiry(exp, locale)}` : m.circleGuest;
    }
    return null;
  }

  function jobPercent(job: AsyncJobRecord): number {
    if (job.state === "completed") return 100;
    if (job.progress.total_bytes && job.progress.total_bytes > 0) {
      return Math.min(100, Math.round((job.progress.bytes_done / job.progress.total_bytes) * 100));
    }
    return job.state === "verifying" ? 90 : job.state === "running" ? 45 : 10;
  }

  function commitLayout(next: OverviewCardLayoutItem[]) {
    cardLayout = next;
    saveCardLayout(next);
  }

  function handleToggleCardVisible(id: OverviewCardId) {
    commitLayout(toggleCardVisible(cardLayout, id));
  }

  function handleToggleCardSpan(id: OverviewCardId) {
    commitLayout(toggleCardSpan(cardLayout, id));
  }

  function handleMoveCard(id: OverviewCardId, delta: -1 | 1) {
    commitLayout(moveVisibleCard(cardLayout, id, delta));
  }

  function handleResetDeck() {
    cardLayout = resetCardLayout();
  }

  function handleCardDragStart(id: OverviewCardId, e: DragEvent) {
    if (!deckEditing) return;
    draggingCardId = id;
    if (e.dataTransfer) {
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", id);
    }
  }

  function handleCardDragOver(id: OverviewCardId, e: DragEvent) {
    if (!deckEditing || !draggingCardId || draggingCardId === id) return;
    e.preventDefault();
    if (e.dataTransfer) {
      e.dataTransfer.dropEffect = "move";
    }
    dragOverCardId = id;
  }

  function handleCardDragLeave(id: OverviewCardId) {
    if (dragOverCardId === id) {
      dragOverCardId = null;
    }
  }

  function handleCardDrop(targetId: OverviewCardId, e: DragEvent) {
    if (!deckEditing) return;
    e.preventDefault();
    const rawSource = draggingCardId ?? (e.dataTransfer?.getData("text/plain") as OverviewCardId | "");
    if (rawSource && rawSource !== targetId) {
      commitLayout(reorderCard(cardLayout, rawSource as OverviewCardId, targetId));
    }
    draggingCardId = null;
    dragOverCardId = null;
  }

  function handleCardDragEnd() {
    draggingCardId = null;
    dragOverCardId = null;
  }

  function highlightPeerInTopology(orgId: string | null) {
    if (!orgId) {
      hoveredTrackId = null;
      return;
    }
    if (visiblePeerIds.has(orgId)) {
      hoveredTrackId = orgId;
    } else if (hasCluster) {
      hoveredTrackId = "__cluster__";
    }
  }

  // Reset fleet expansion when dropping below 5 peers
  $effect(() => {
    if (!hasCluster) {
      fleetOpen = false;
      fleetQuery = "";
      fleetFilter = "all";
    }
  });

  // 100ms ticker for smooth countdown bar while approvals are pending
  $effect(() => {
    if (approvals.length === 0) return;
    nowMs = Date.now();
    const timer = window.setInterval(() => {
      nowMs = Date.now();
    }, 100);
    return () => window.clearInterval(timer);
  });

  // Keep a valid active approval selected
  $effect(() => {
    if (approvals.length > 0) {
      if (!selectedApprovalId || !approvals.some((a) => a.approval_id === selectedApprovalId)) {
        selectedApprovalId = approvals[0].approval_id;
        showTechPayload = false;
        submitError = null;
      }
    } else {
      selectedApprovalId = null;
    }
  });

  function remainingMsFor(item: PendingApproval): number {
    if (typeof item.remaining_ms === "number") {
      const elapsed = Math.max(0, nowMs - approvalSyncedAtMs);
      return Math.max(0, item.remaining_ms - elapsed);
    }
    const parsed = Date.parse(item.expires_at);
    return Number.isFinite(parsed) ? Math.max(0, parsed - nowMs) : 0;
  }

  function totalTtlFor(item: PendingApproval): number {
    if (typeof item.total_ttl_ms === "number" && item.total_ttl_ms > 0) {
      return item.total_ttl_ms;
    }
    return Math.max(item.remaining_ms ?? 60_000, 60_000);
  }

  let selectedApproval = $derived(
    approvals.find((a) => a.approval_id === selectedApprovalId) ?? approvals[0] ?? null,
  );

  let selectedApprovalRemaining = $derived(
    selectedApproval ? remainingMsFor(selectedApproval) : 0,
  );

  let selectedApprovalExpired = $derived(
    selectedApproval ? selectedApprovalRemaining <= 0 : false,
  );

  let selectedApprovalPct = $derived(
    selectedApproval
      ? Math.max(
          0,
          Math.min(100, (selectedApprovalRemaining / totalTtlFor(selectedApproval)) * 100),
        )
      : 0,
  );

  let selectedApprovalUrgent = $derived(
    selectedApproval !== null && !selectedApprovalExpired && selectedApprovalRemaining <= 10_000,
  );

  let selectedApprovalView = $derived(
    selectedApproval ? formatApprovalView(selectedApproval, locale) : null,
  );

  let recentAudit = $derived(
    audit.events.slice(0, 5).map((row) => ({
      row,
      h: humanizeAuditRow(row, locale),
    })),
  );

  let activeAuditRow = $derived<AuditEventRow | null>(
    selectedAuditSeq === null
      ? null
      : audit.events.find((e) => e.sequence === selectedAuditSeq) ?? null,
  );

  let activePeer = $derived<TrustedPeer | null>(
    selectedPeerOrgId === null
      ? null
      : peers.find((p) => p.org_id === selectedPeerOrgId) ?? null,
  );

  let activeComputeJob = $derived<ComputeJobSummary | null>(
    selectedComputeJobId === null
      ? null
      : compute.jobs.find((j) => j.id === selectedComputeJobId) ?? null,
  );

  let quickAgentRows = $derived(
    agents.agents.map((agent) => {
      const unavailable = !agent.installed && agent.readiness === "unavailable";
      return {
        agent,
        unavailable,
        toggleDisabled: (!agent.installed && !agent.selected) || togglingAgentId === agent.id,
      };
    }),
  );

  function dotToneClass(tone: "ok" | "warn" | "danger" | "neutral"): string {
    if (tone === "ok") return "dot-ok";
    if (tone === "danger") return "dot-danger";
    if (tone === "warn") return "dot-warn";
    return "dot-muted";
  }

  function folderBasename(path: string): string {
    const clean = path.replace(/[\\/]+$/, "");
    const parts = clean.split(/[\\/]/);
    return parts[parts.length - 1] || path;
  }

  function openPeerSheet(orgId: string) {
    selectedAuditSeq = null;
    selectedComputeJobId = null;
    selectedPeerOrgId = orgId;
  }

  function openAuditSheet(seq: number) {
    selectedPeerOrgId = null;
    selectedComputeJobId = null;
    selectedAuditSeq = seq;
  }

  function openComputeSheet(jobId: string) {
    selectedPeerOrgId = null;
    selectedAuditSeq = null;
    selectedComputeJobId = jobId;
  }

  async function handleRevokeCurrentPeer() {
    if (!activePeer) return;
    const targetOrg = activePeer.org_id;
    await onRevokePeer(targetOrg);
    selectedPeerOrgId = null;
  }

  async function handleReverifyAudit() {
    if (!onReloadAudit || verifyingAudit) return;
    verifyingAudit = true;
    try {
      await onReloadAudit();
    } finally {
      verifyingAudit = false;
    }
  }

  async function handleSubmitApproval(decision: "allow_once" | "deny") {
    if (!selectedApproval || selectedApprovalExpired || submittingId) return;
    submitError = null;
    submittingId = selectedApproval.approval_id;
    try {
      await onDecide(selectedApproval.approval_id, decision);
    } catch (err) {
      submitError = err instanceof Error ? err.message : "Failed";
    } finally {
      submittingId = null;
    }
  }

  async function handleQuickToggleAgent(agentId: string, nextOn: boolean) {
    if (togglingAgentId) return;
    const currentSelected = agents.agents.filter((a) => a.selected).map((a) => a.id);
    const nextIds = nextOn
      ? Array.from(new Set([...currentSelected, agentId]))
      : currentSelected.filter((id) => id !== agentId);
    const currentDefault = agents.default_agent || "";
    const nextDefault = nextIds.includes(currentDefault) ? currentDefault : nextIds[0] || "";
    togglingAgentId = agentId;
    try {
      await onSaveAgents(nextIds, nextDefault, agents.allowed_workdir || "");
    } catch {
      // Error toast is already surfaced by App
    } finally {
      togglingAgentId = null;
    }
  }

  function cardBadge(id: OverviewCardId): string | number | undefined {
    switch (id) {
      case "agents-deck":
        return selectedAgentsCount;
      case "activity-pulse":
        return audit.total_events > 0 ? audit.total_events : undefined;
      case "boundary-bay":
        return surfaces.surface_roots.length + compute.jobs.length;
      case "peers-dock":
        return peers.length;
      case "knock-doorbell":
        return knocks.length > 0 ? knocks.length : undefined;
      case "async-transfers":
        return activeJobs.length > 0 ? activeJobs.length : jobs.length || undefined;
      case "node-telemetry":
        return audit.verified ? "OK" : "!";
    }
  }

  function onWindowKeydown(e: KeyboardEvent) {
    if (
      shortcutsDisabled ||
      activeAuditRow !== null ||
      activePeer !== null ||
      activeComputeJob !== null ||
      !selectedApproval ||
      selectedApprovalExpired ||
      submittingId
    ) {
      return;
    }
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
      void handleSubmitApproval("allow_once");
    } else if (e.key === "n" || e.key === "N") {
      e.preventDefault();
      void handleSubmitApproval("deny");
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

<div class="canvas-scroll">
  <section class="overview-canvas" aria-label={m.overviewHeading}>
    <h1 class="sr-only">{m.overviewHeading}</h1>

    <!-- Top Visual Anchor: Scalable Multi-Device Spatial Bézier Topology Stage -->
    <div
      class={["topo-card", "sheen-surface", killActive && "paused"]}
      {@attach pointerSurface}
      data-testid="overview-topology"
    >
      <!-- Minimal Top Eyebrow Bar -->
      <div class="topo-eyebrow">
        <span class="topo-summary nums">{eyebrowSummary}</span>

        <div class="topo-eyebrow-actions">
          {#if hasCluster}
            <button
              type="button"
              class="btn btn-sm btn-ghost eyebrow-toggle"
              aria-expanded={fleetOpen}
              onclick={() => (fleetOpen = !fleetOpen)}
            >
              <span>
                {fleetOpen ? m.topoClusterCollapse : `${m.topoClusterExpand} ${peers.length}`}
              </span>
              <span class={["chev", fleetOpen && "open"]}>
                <Icon name="chevron" size={12} />
              </span>
            </button>
          {/if}

          <button
            type="button"
            class="btn btn-sm btn-secondary"
            data-testid="topo-pair-btn"
            onclick={onOpenPairModal}
          >
            <Icon name="plus" size={12} />
            <span>{m.topoPairQuickBtn}</span>
          </button>
        </div>
      </div>

      <!-- Main Multi-Device Bézier Stage with Drafting Dot-Grid Loupe -->
      <div class="topo-stage" {@attach pointerSurface}>
        <div class="topo-dot-grid" aria-hidden="true"></div>

        <!-- Left Column: 0 / 1-4 / 3+Cluster Remote Device Nodes -->
        <div class="topo-left-col" style="min-height: {stageHeight}px;">
          {#if sortedPeers.length === 0}
            <button
              type="button"
              class="topo-empty-node magnetic-item"
              {@attach magneticPull}
              data-testid="topo-empty-node"
              onclick={onOpenPairModal}
            >
              <span class="empty-node-icon">
                <Icon name="plus" size={14} />
              </span>
              <span class="node-copy">
                <span class="node-title">{m.topoRemoteEmpty}</span>
                <span class="node-sub">{m.topoEmptyHint}</span>
              </span>
            </button>
          {:else}
            {#each peerTracks as track (track.peer.org_id)}
              <button
                type="button"
                class={[
                  "topo-peer-node",
                  "magnetic-item",
                  hoveredTrackId === track.peer.org_id && "active-hover",
                ]}
                {@attach magneticPull}
                data-testid="topo-peer-node"
                onmouseenter={() => (hoveredTrackId = track.peer.org_id)}
                onmouseleave={() => (hoveredTrackId = null)}
                onfocusin={() => (hoveredTrackId = track.peer.org_id)}
                onfocusout={() => (hoveredTrackId = null)}
                onclick={() => openPeerSheet(track.peer.org_id)}
              >
                <span class={["dot", track.peer.online === true ? "dot-ok" : "dot-muted"]}></span>
                <span class="node-copy">
                  <span class="node-title">
                    {track.name}
                    {#if peerCircleBadge(track.peer)}
                      <span class={["circle-micro", peerCircle(track.peer)]}>
                        {peerCircleBadge(track.peer)}
                      </span>
                    {/if}
                  </span>
                  <span class="node-sub nums">{track.capMeta}</span>
                </span>
                <span class="node-chevron" aria-hidden="true">
                  <Icon name="arrow-right" size={11} />
                </span>
              </button>
            {/each}

            {#if hasCluster}
              <button
                type="button"
                class={[
                  "topo-cluster-node",
                  "magnetic-item",
                  (hoveredTrackId === "__cluster__" || fleetOpen) && "active-hover",
                ]}
                {@attach magneticPull}
                data-testid="topo-cluster-node"
                aria-expanded={fleetOpen}
                onmouseenter={() => (hoveredTrackId = "__cluster__")}
                onmouseleave={() => (hoveredTrackId = null)}
                onfocusin={() => (hoveredTrackId = "__cluster__")}
                onfocusout={() => (hoveredTrackId = null)}
                onclick={() => (fleetOpen = !fleetOpen)}
              >
                <span class="cluster-badge nums">+{clusterOverflowCount}</span>
                <span class="node-copy">
                  <span class="node-title">+{clusterOverflowCount} {m.topoClusterMoreSuffix}</span>
                  <span class="node-sub">
                    {fleetOpen ? m.topoClusterCollapse : `${m.topoClusterExpand} ${peers.length}`}
                  </span>
                </span>
                <span class={["chev", fleetOpen && "open"]}>
                  <Icon name="chevron" size={12} />
                </span>
              </button>
            {/if}
          {/if}
        </div>

        <!-- Center Track: Cubic Bézier Fan SVG + Encrypted Relay Hub -->
        <div class="topo-center-track" style="height: {stageHeight}px;">
          <svg
            class="topo-svg"
            viewBox="0 0 360 {stageHeight}"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <!-- Left fan curves into Relay Hub (180, stageCenterY) -->
            {#if sortedPeers.length === 0}
              <path
                d={bezierToHub(stageCenterY)}
                class={["topo-path", killActive ? "paused" : "idle-dashed"]}
              />
            {:else}
              {#each peerTracks as track (track.peer.org_id)}
                <path
                  d={track.path}
                  class={[
                    "topo-path",
                    peerCircle(track.peer) === "friend" && "circle-friend",
                    peerCircle(track.peer) === "guest" && "circle-guest",
                    killActive && "paused",
                    !killActive &&
                      track.isActive &&
                      (track.peer.online === true ? "lit-ok" : "lit-ink"),
                    !killActive && track.isDimmed && "dimmed",
                  ]}
                />
              {/each}

              {#if hasCluster}
                {#each clusterPaths as d, i (i)}
                  <path
                    {d}
                    class={[
                      "topo-path",
                      "cluster-strand",
                      killActive && "paused",
                      !killActive && isClusterLit && "lit-ink",
                      !killActive && isClusterDimmed && "dimmed",
                    ]}
                  />
                {/each}
              {/if}
            {/if}

            <!-- Main Trunk: Relay Hub -> Local Node -->
            <line
              x1="180"
              y1={stageCenterY}
              x2="358"
              y2={stageCenterY}
              class={["topo-trunk", killActive && "paused"]}
            />

            {#if !killActive}
              <line
                x1="180"
                y1={stageCenterY}
                x2="358"
                y2={stageCenterY}
                class={["topo-flow-pulse", activeJobs.length > 0 && "transfer-active"]}
              />
              {#if auditPulseSeq > 0}
                {#key auditPulseSeq}
                  <line
                    x1="180"
                    y1={stageCenterY}
                    x2="358"
                    y2={stageCenterY}
                    class="topo-event-sweep"
                  />
                {/key}
              {/if}
            {/if}
          </svg>

          <!-- Centered Relay Hub Pill -->
          <div class={["relay-hub", "magnetic-item", channelTone]} {@attach magneticPull}>
            <span
              class={[
                "dot",
                channelTone === "ok" && "dot-ok",
                channelTone === "danger" && "dot-danger",
                channelTone === "warn" && "dot-warn",
              ]}
            ></span>
            <span class="hub-copy">
              <span class="channel-label">{channelLabel}</span>
              {#if relayHost && relayHost !== "-" && !killActive}
                <span class="channel-host mono">{relayHost}</span>
              {/if}
            </span>
          </div>
        </div>

        <!-- Right Column: Local Node -->
        <div class="topo-right-col">
          <button
            type="button"
            class="topo-local-node magnetic-item"
            {@attach magneticPull}
            onclick={onOpenAccess}
          >
            <span class="node-copy right-align">
              <span class="node-title">{nodeLabel}</span>
              <span class="node-sub nums">{localSubtitle}</span>
            </span>
            <span class={["node-icon-ring", killActive ? "paused" : "local"]}>
              <Icon name="overview" size={16} />
            </span>
          </button>
        </div>
      </div>

      <!-- Expandable Fleet Matrix for 5-50+ Devices -->
      {#if hasCluster}
        <Collapsible open={fleetOpen}>
          <div class="fleet-panel" data-testid="fleet-matrix">
            <div class="fleet-toolbar">
              <div class="fleet-search">
                <Icon name="search" size={13} />
                <input
                  bind:value={fleetQuery}
                  placeholder={m.topoFleetSearchPlaceholder}
                  class="fleet-search-input"
                  aria-label={m.topoFleetSearchPlaceholder}
                />
              </div>

              <div class="fleet-filters" role="group" aria-label={m.topoFleetFilterAll}>
                <button
                  type="button"
                  class={["fleet-pill", fleetFilter === "all" && "active"]}
                  onclick={() => (fleetFilter = "all")}
                >
                  {m.topoFleetFilterAll} ({sortedPeers.length})
                </button>
                <button
                  type="button"
                  class={["fleet-pill", fleetFilter === "online" && "active"]}
                  onclick={() => (fleetFilter = "online")}
                >
                  {m.topoFleetFilterOnline} ({onlinePeersCount})
                </button>
              </div>
            </div>

            <div class="fleet-grid-scroll">
              {#if filteredFleetPeers.length === 0}
                <div class="fleet-empty">{m.topoFleetEmpty}</div>
              {:else}
                <div class="fleet-grid">
                  {#each filteredFleetPeers as peer (peer.org_id)}
                    <button
                      type="button"
                      class="fleet-card"
                      onclick={() => openPeerSheet(peer.org_id)}
                    >
                      <span class={["dot", peer.online === true ? "dot-ok" : "dot-muted"]}></span>
                      <span class="fleet-card-copy">
                        <span class="fleet-card-name truncate">
                          {formatPeerDisplayName(peer, locale)}
                        </span>
                        <span class="fleet-card-meta nums">{peerCapMeta(peer)}</span>
                      </span>
                      <span class="fleet-card-arrow" aria-hidden="true">
                        <Icon name="arrow-right" size={12} />
                      </span>
                    </button>
                  {/each}
                </div>
              {/if}
            </div>
          </div>
        </Collapsible>
      {/if}

      {#if killActive}
        <div class="topo-paused-bar">
          <span class="paused-notice">
            <span class="dot dot-danger"></span>
            <span>{m.topoPausedNotice}</span>
          </span>
          <button
            type="button"
            class="btn btn-sm btn-danger-solid"
            disabled={busyKill}
            onclick={() => void onResumeNode()}
          >
            <Icon name="play" size={11} />
            <span>{m.killSwitchResume}</span>
          </button>
        </div>
      {/if}
    </div>

    <!-- High-Priority In-Place Morph Approval Focus Card -->
    {#if approvals.length > 0 && selectedApproval && selectedApprovalView}
      <article
        class="approval-focus-card sheen-surface"
        {@attach pointerSurface}
        aria-label={m.approvalFocusTitle}
      >
        <div class="approval-rail">
          <div
            class={[
              "approval-fill",
              (selectedApprovalUrgent || selectedApprovalExpired) && "danger",
            ]}
            style="width: {selectedApprovalPct}%"
          ></div>
        </div>

        <div class="approval-body">
          <div class="approval-top">
            <div class="approval-top-left">
              <span
                class={[
                  "approval-state-pill",
                  (selectedApprovalUrgent || selectedApprovalExpired) && "danger",
                ]}
              >
                <span
                  class={[
                    "dot",
                    selectedApprovalUrgent || selectedApprovalExpired ? "dot-danger" : "dot-warn",
                  ]}
                ></span>
                <span>{m.approvalFocusTitle}</span>
              </span>

              {#if approvals.length > 1}
                <div class="approval-switcher" role="tablist" aria-label={m.approvalFocusTitle}>
                  {#each approvals as item, idx (item.approval_id)}
                    <button
                      type="button"
                      role="tab"
                      aria-selected={selectedApproval.approval_id === item.approval_id}
                      class={[
                        "switch-pill",
                        selectedApproval.approval_id === item.approval_id && "active",
                      ]}
                      onclick={() => {
                        selectedApprovalId = item.approval_id;
                        showTechPayload = false;
                        submitError = null;
                      }}
                    >
                      {idx + 1} / {approvals.length}
                    </button>
                  {/each}
                </div>
              {/if}
            </div>

            <div class="approval-top-right">
              <span class="approval-status-text">
                {selectedApprovalExpired ? m.approvalTimedOutLabel : m.approvalWaitingLabel}
              </span>
              <span
                class={[
                  "approval-timer",
                  "mono",
                  "nums",
                  (selectedApprovalUrgent || selectedApprovalExpired) && "text-danger",
                ]}
              >
                {selectedApprovalExpired ? "0:00" : formatCountdown(selectedApprovalRemaining)}
              </span>
            </div>
          </div>

          <div class="approval-headline">
            <h2 class="ts-title">{selectedApprovalView.title}</h2>
            <p class="approval-scope">
              {selectedApprovalExpired ? m.approvalExpiredNote : m.approvalScopeNotice}
            </p>
          </div>

          <dl class="approval-meta">
            <div class="meta-cell">
              <dt>{m.fieldCaller}</dt>
              <dd>{selectedApprovalView.callerName}</dd>
            </div>
            <div class="meta-cell">
              <dt>{m.fieldTarget}</dt>
              <dd>{selectedApprovalView.targetName}</dd>
            </div>
          </dl>

          {#if selectedApprovalView.paramPairs.length > 0}
            <div class="param-box">
              <div class="param-box-label">{m.fieldParams}</div>
              <dl class="param-list">
                {#each selectedApprovalView.paramPairs as pair}
                  <div class="param-row">
                    <dt>{pair.label}</dt>
                    <dd class="mono" data-selectable="true">{pair.value}</dd>
                  </div>
                {/each}
              </dl>
            </div>
          {/if}

          <div class="tech-wrap">
            <button
              type="button"
              class="tech-toggle"
              aria-expanded={showTechPayload}
              onclick={() => (showTechPayload = !showTechPayload)}
            >
              <span>{m.techPayloadToggle}</span>
              <span class={["chev", showTechPayload && "open"]}>
                <Icon name="chevron" size={13} />
              </span>
            </button>

            <Collapsible open={showTechPayload}>
              <pre class="code-block" data-selectable="true">{`approval_id:  ${selectedApproval.approval_id}
template:     ${selectedApprovalView.templateName}
caller_org:   ${selectedApproval.caller_org_id}
instance_id:  ${selectedApproval.caller_instance_id || "-"}
request_hash: ${selectedApproval.request_hash || "-"}

${JSON.stringify(selectedApproval.params_summary || {}, null, 2)}`}</pre>
            </Collapsible>
          </div>

          {#if submitError}
            <div class="inline-error" role="alert">{submitError}</div>
          {/if}
        </div>

        <div class="approval-footer">
          <span class="shortcut-hint">{m.approvalShortcutsHint}</span>

          {#if selectedApprovalExpired}
            <button
              type="button"
              class="btn btn-secondary btn-lg"
              onclick={() => onDismissExpired(selectedApproval.approval_id)}
            >
              {m.approvalDismissExpired}
            </button>
          {:else}
            <div class="approval-actions">
              <button
                type="button"
                class="btn btn-secondary btn-lg"
                disabled={submittingId !== null}
                onclick={() => void handleSubmitApproval("deny")}
              >
                <span>{m.approvalDeny}</span>
                <kbd>N</kbd>
              </button>
              <button
                type="button"
                class="ts-button"
                disabled={submittingId !== null}
                onclick={() => void handleSubmitApproval("allow_once")}
              >
                <span>{submittingId ? m.approvalSigning : m.approvalAllowOnce}</span>
                {#if !submittingId}<kbd>Y</kbd>{/if}
              </button>
            </div>
          {/if}
        </div>
      </article>
    {/if}

    <!-- Stranger Doorbell Live Card (surfaces quietly only when knocks arrive) -->
    {#if knocks.length > 0 && !visibleCardMap.get("knock-doorbell")}
      <article class="knock-live-card sheen-surface" {@attach pointerSurface} data-testid="overview-knock-banner">
        <div class="knock-live-head">
          <span class="knock-live-title">
            <Icon name="bell" size={14} />
            <span>{m.cardKnockTitle}</span>
            <span class="micro-tag warn nums">{knocks.length}</span>
          </span>
        </div>
        <div class="knock-list">
          {#each knocks as k (k.knock_id)}
            <div class="knock-row">
              <div class="knock-info">
                <span class="knock-sender">{k.sender_name} <code class="mono">({k.sender_org_id})</code></span>
                <span class="knock-meta">{k.requested_surface_kind}:{k.requested_surface_id} · {k.requested_purpose}</span>
              </div>
              <div class="knock-actions">
                <button type="button" class="btn btn-sm btn-ghost" onclick={() => void onDecideKnock?.(k.knock_id, "reject", k)}>{m.cardKnockReject}</button>
                <button type="button" class="btn btn-sm btn-danger-outline" onclick={() => void onDecideKnock?.(k.knock_id, "block", k)}>{m.cardKnockBlock}</button>
                <button type="button" class="btn btn-sm btn-secondary" onclick={() => void onDecideKnock?.(k.knock_id, "allow_guest_once", k)}>{m.cardKnockAllowOnce}</button>
                <button type="button" class="btn btn-sm btn-primary" onclick={() => void onDecideKnock?.(k.knock_id, "promote_friend", k)}>{m.cardKnockPromoteFriend}</button>
              </div>
            </div>
          {/each}
        </div>
      </article>
    {/if}

    <!-- Lower Zone: Modular Spatial Card Deck (12-column dense container) -->
    <section class="deck-zone" aria-label={m.deckSectionTitle} data-testid="overview-card-deck">
      <div class="deck-bar">
        <div class="deck-bar-left">
          <span class="deck-bar-title">{m.deckSectionTitle}</span>
          <span class="deck-bar-count nums">
            {visibleCards.length} / {OVERVIEW_CARD_REGISTRY.length}
          </span>
          {#if togglingAgentId}
            <span class="saving-inline">{m.capSaving}</span>
          {/if}
        </div>

        <div class="deck-bar-actions">
          {#if deckEditing}
            <button
              type="button"
              class="btn btn-sm btn-ghost"
              data-testid="deck-reset-btn"
              onclick={handleResetDeck}
            >
              <Icon name="refresh" size={12} />
              <span>{m.deckResetBtn}</span>
            </button>
            <button
              type="button"
              class="btn btn-sm btn-primary"
              data-testid="deck-done-btn"
              onclick={() => {
                deckEditing = false;
                draggingCardId = null;
                dragOverCardId = null;
              }}
            >
              <Icon name="check" size={12} />
              <span>{m.deckDoneBtn}</span>
            </button>
          {:else}
            <button
              type="button"
              class="btn btn-sm btn-ghost deck-customize-btn"
              data-testid="deck-customize-btn"
              onclick={() => (deckEditing = true)}
            >
              <Icon name="layout" size={12} />
              <span>{m.deckCustomizeBtn}</span>
            </button>
          {/if}
        </div>
      </div>

      <!-- Inline Card Library Tray when customizing -->
      <Collapsible open={deckEditing}>
        <div class="card-library" data-testid="deck-library">
          <p class="library-hint">{m.deckLibraryHint}</p>
          <div class="library-chips">
            {#each libraryEntries as entry (entry.def.id)}
              <button
                type="button"
                class={["library-chip", entry.isVisible && "active"]}
                aria-pressed={entry.isVisible}
                data-testid={`library-toggle-${entry.def.id}`}
                onclick={() => handleToggleCardVisible(entry.def.id)}
              >
                <span class="library-chip-icon" aria-hidden="true">
                  <Icon name={entry.isVisible ? "check" : "plus"} size={12} />
                </span>
                <span class="library-chip-copy">
                  <span class="library-chip-title">{m[entry.def.titleKey]}</span>
                  <span class="library-chip-desc">{m[entry.def.descKey]}</span>
                </span>
              </button>
            {/each}
          </div>
        </div>
      </Collapsible>

      <!-- 12-Column Responsive Dense Card Container -->
      {#if visibleCards.length === 0}
        <div class="deck-empty-box" data-testid="deck-empty">
          <p>{m.deckEmptyState}</p>
          <button type="button" class="btn btn-sm btn-secondary" onclick={handleResetDeck}>
            <Icon name="refresh" size={12} />
            <span>{m.deckResetBtn}</span>
          </button>
        </div>
      {:else}
        <div class="card-deck-grid" data-testid="card-deck-grid">
          {#each visibleCardEntries as entry, idx (entry.item.id)}
            <OverviewCard
              cardId={entry.item.id}
              title={m[entry.def.titleKey]}
              icon={entry.def.icon}
              badge={cardBadge(entry.item.id)}
              span={entry.item.span}
              editing={deckEditing}
              canMovePrev={idx > 0}
              canMoveNext={idx < visibleCardEntries.length - 1}
              isDragging={draggingCardId === entry.item.id}
              isDragOver={dragOverCardId === entry.item.id}
              {m}
              onToggleSpan={() => handleToggleCardSpan(entry.item.id)}
              onHide={() => handleToggleCardVisible(entry.item.id)}
              onMovePrev={() => handleMoveCard(entry.item.id, -1)}
              onMoveNext={() => handleMoveCard(entry.item.id, 1)}
              onDragStart={(e) => handleCardDragStart(entry.item.id, e)}
              onDragOver={(e) => handleCardDragOver(entry.item.id, e)}
              onDragLeave={() => handleCardDragLeave(entry.item.id)}
              onDrop={(e) => handleCardDrop(entry.item.id, e)}
              onDragEnd={handleCardDragEnd}
            >
              {#snippet headerAction()}
                {#if entry.item.id === "agents-deck"}
                  <button type="button" class="col-link" onclick={onOpenAccess}>
                    <span>{m.cardAgentsAction}</span>
                    <span class="link-arrow" aria-hidden="true">
                      <Icon name="arrow-right" size={12} />
                    </span>
                  </button>
                {:else if entry.item.id === "activity-pulse"}
                  <button type="button" class="col-link" onclick={onOpenAudit}>
                    <span>{m.cardPulseAction}</span>
                    <span class="link-arrow" aria-hidden="true">
                      <Icon name="arrow-right" size={12} />
                    </span>
                  </button>
                {:else if entry.item.id === "boundary-bay"}
                  <button type="button" class="col-link" onclick={onOpenAccess}>
                    <span>{m.cardBoundaryAction}</span>
                    <span class="link-arrow" aria-hidden="true">
                      <Icon name="arrow-right" size={12} />
                    </span>
                  </button>
                {:else if entry.item.id === "peers-dock"}
                  <button type="button" class="col-link" onclick={onOpenPairModal}>
                    <Icon name="plus" size={12} />
                    <span>{m.cardPeersPairShort}</span>
                  </button>
                {:else if entry.item.id === "node-telemetry"}
                  <button
                    type="button"
                    class="col-link"
                    disabled={verifyingAudit || !onReloadAudit}
                    onclick={() => void handleReverifyAudit()}
                  >
                    <Icon name="refresh" size={12} />
                    <span>{m.auditReverify}</span>
                  </button>
                {/if}
              {/snippet}

              <!-- Card 1: Local AI Agents Control Deck (tactile tiles + Fluid Switch) -->
              {#if entry.item.id === "agents-deck"}
                {#if quickAgentRows.length === 0}
                  <div class="card-empty">
                    <p>{m.overviewQuickCapsEmpty}</p>
                  </div>
                {:else}
                  <div class={["agent-tile-grid", entry.item.span === "wide" && "wide"]}>
                    {#each quickAgentRows as agentRow (agentRow.agent.id)}
                      <div class={["agent-tile", agentRow.unavailable && "muted"]}>
                        <div class="agent-tile-top">
                          <div class="agent-tile-title-row">
                            <span
                              class={[
                                "dot",
                                agentRow.agent.selected
                                  ? "dot-ok"
                                  : agentRow.unavailable
                                    ? "dot-warn"
                                    : "dot-muted",
                              ]}
                            ></span>
                            <span
                              class="agent-tile-name truncate"
                              title={agentRow.agent.display_name || agentRow.agent.id}
                            >
                              {agentRow.agent.display_name || agentRow.agent.id}
                            </span>
                          </div>

                          <Tooltip
                            text={agentRow.unavailable ? m.capAgentUnavailableHint : ""}
                            placement="left"
                            disabled={!agentRow.unavailable}
                          >
                            <button
                              type="button"
                              role="switch"
                              aria-checked={agentRow.agent.selected}
                              aria-label={agentRow.agent.display_name || agentRow.agent.id}
                              disabled={agentRow.toggleDisabled}
                              class="switch"
                              onclick={() =>
                                void handleQuickToggleAgent(
                                  agentRow.agent.id,
                                  !agentRow.agent.selected,
                                )}
                            >
                              <span class="switch-thumb"></span>
                            </button>
                          </Tooltip>
                        </div>

                        <div class="agent-tile-meta">
                          {#if formatAgentVersion(agentRow.agent.version)}
                            <span
                              class="meta-mono mono"
                              title={formatAgentVersion(agentRow.agent.version)}
                            >
                              {formatAgentVersion(agentRow.agent.version)}
                            </span>
                          {/if}
                          {#if agents.default_agent === agentRow.agent.id && agentRow.agent.selected}
                            <span class="micro-tag">{m.capDefaultTag}</span>
                          {/if}
                          {#if agentRow.unavailable}
                            <span class="micro-tag warn">{m.capAgentUnavailable}</span>
                          {:else if !agentRow.agent.installed}
                            <span class="micro-tag">{m.capAgentMissing}</span>
                          {/if}
                        </div>
                      </div>
                    {/each}
                  </div>
                {/if}

              <!-- Card 2: Live Security Pulse (3px ratio bar + 1px hairline timeline) -->
              {:else if entry.item.id === "activity-pulse"}
                {#if auditStats.total > 0}
                  <div class="pulse-ratio-wrap">
                    <div class="pulse-ratio-bar" aria-hidden="true">
                      {#if auditStats.okPct > 0}
                        <span class="ratio-seg ok" style="width: {auditStats.okPct}%"></span>
                      {/if}
                      {#if auditStats.blockedPct > 0}
                        <span class="ratio-seg danger" style="width: {auditStats.blockedPct}%"></span>
                      {/if}
                      {#if auditStats.controlPct > 0}
                        <span class="ratio-seg neutral" style="width: {auditStats.controlPct}%"></span>
                      {/if}
                    </div>
                    <div class="pulse-ratio-legend nums">
                      <span><i class="dot dot-ok"></i>{m.cardPulseAllowedLabel} {auditStats.ok}</span>
                      <span><i class="dot dot-danger"></i>{m.cardPulseBlockedLabel} {auditStats.blocked}</span>
                      <span><i class="dot dot-muted"></i>{m.cardPulseControlLabel} {auditStats.control}</span>
                    </div>
                  </div>
                {/if}

                {#if recentAudit.length === 0}
                  <div class="card-empty">
                    <p>{m.overviewRecentEmpty}</p>
                  </div>
                {:else}
                  <div class="pulse-timeline">
                    {#each recentAudit as auditItem (auditItem.row.sequence)}
                      <button
                        type="button"
                        class={["pulse-row", auditItem.row.isNew && "row-sse-new"]}
                        onclick={() => openAuditSheet(auditItem.row.sequence)}
                      >
                        <span class="pulse-rail-cell" aria-hidden="true">
                          <span class={["dot", "pulse-dot", dotToneClass(auditItem.h.tone)]}></span>
                        </span>
                        <span class="pulse-copy">
                          <span class="pulse-title truncate">{auditItem.h.title}</span>
                          <span class="pulse-source truncate">{auditItem.h.sourceName}</span>
                        </span>
                        <span class="pulse-trailing">
                          <span class="pulse-time mono nums">
                            {formatClockTime(auditItem.row.event.occurred_at)}
                          </span>
                          <span class="pulse-arrow" aria-hidden="true">
                            <Icon name="arrow-right" size={12} />
                          </span>
                        </span>
                      </button>
                    {/each}
                  </div>
                {/if}

              <!-- Card 3: Shared Boundaries & Controlled Compute (dual-bay exposure card) -->
              {:else if entry.item.id === "boundary-bay"}
                <div class="boundary-stack">
                  <!-- Upper Bay: Read-only folders chip dock -->
                  <div class="boundary-bay-sec">
                    <div class="bay-head">
                      <span class="bay-label">
                        <Icon name="folder" size={12} />
                        <span>{m.overviewFoldersSummary}</span>
                      </span>
                      <span class="bay-status">
                        <span class={["dot", surfaces.worker_available ? "dot-ok" : "dot-muted"]}></span>
                        <span>{surfaces.worker_available ? m.capWorkerReady : m.capWorkerMissing}</span>
                      </span>
                    </div>

                    {#if surfaces.surface_roots.length === 0}
                      <button type="button" class="bay-empty-btn" onclick={onOpenAccess}>
                        {m.overviewNoFoldersShort}
                      </button>
                    {:else}
                      <div class="folder-chip-dock">
                        {#each surfaces.surface_roots.slice(0, 4) as root (root)}
                          <Tooltip text={root} placement="top">
                            <button type="button" class="folder-chip" onclick={onOpenAccess}>
                              {folderBasename(root)}
                            </button>
                          </Tooltip>
                        {/each}
                        {#if surfaces.surface_roots.length > 4}
                          <button type="button" class="folder-chip nums" onclick={onOpenAccess}>
                            +{surfaces.surface_roots.length - 4}
                          </button>
                        {/if}
                      </div>
                    {/if}
                  </div>

                  <!-- Lower Bay: Registered compute templates capsules -->
                  <div class="boundary-bay-sec lower">
                    <div class="bay-head">
                      <span class="bay-label">
                        <Icon name="cpu" size={12} />
                        <span>{m.cardBoundaryComputeTitle}</span>
                      </span>
                      <span class="bay-status nums">
                        {compute.active_on_node
                          ? m.capComputeMounted
                          : compute.configured
                            ? m.capComputeRegistered
                            : m.capComputeEmpty}
                      </span>
                    </div>

                    {#if compute.jobs.length === 0}
                      <button type="button" class="bay-empty-btn" onclick={onOpenAccess}>
                        {m.capNoCompute}
                      </button>
                    {:else}
                      <div class="compute-capsule-list">
                        {#each compute.jobs as job (job.id)}
                          <button
                            type="button"
                            class="compute-capsule"
                            onclick={() => openComputeSheet(job.id)}
                          >
                            <span class="compute-capsule-main">
                              <span class="compute-id mono truncate">{job.id}</span>
                              <span class="compute-dev truncate">{job.device_label || job.device}</span>
                            </span>
                            <span class="compute-capsule-arrow" aria-hidden="true">
                              <Icon name="arrow-right" size={11} />
                            </span>
                          </button>
                        {/each}
                      </div>
                    {/if}
                  </div>
                </div>

              <!-- Card 4: Trusted Devices Dock (hover synced with top Bézier topology) -->
              {:else if entry.item.id === "peers-dock"}
                {#if sortedPeers.length === 0}
                  <div class="card-empty">
                    <button type="button" class="peers-empty-cta" onclick={onOpenPairModal}>
                      <Icon name="plus" size={13} />
                      <span>{m.topoRemoteEmpty} · {m.topoEmptyHint}</span>
                    </button>
                  </div>
                {:else}
                  <div class={["peers-badge-grid", entry.item.span === "wide" && "wide"]}>
                    {#each sortedPeers.slice(0, entry.item.span === "wide" ? 8 : 6) as peer (peer.org_id)}
                      <button
                        type="button"
                        class={[
                          "peer-badge-card",
                          hoveredTrackId === peer.org_id && "active-link",
                        ]}
                        data-testid={`peer-dock-item-${peer.org_id}`}
                        onmouseenter={() => highlightPeerInTopology(peer.org_id)}
                        onmouseleave={() => highlightPeerInTopology(null)}
                        onfocusin={() => highlightPeerInTopology(peer.org_id)}
                        onfocusout={() => highlightPeerInTopology(null)}
                        onclick={() => openPeerSheet(peer.org_id)}
                      >
                        <span
                          class={[
                            "dot",
                            peer.online === true ? "dot-ok peer-dot-live" : "dot-muted",
                          ]}
                        ></span>
                        <span class="peer-badge-copy">
                          <span class="peer-badge-name truncate">
                            {formatPeerDisplayName(peer, locale)}
                          </span>
                          <span class="peer-badge-meta nums">{peerCapMeta(peer)}</span>
                        </span>
                        <span class="peer-badge-arrow" aria-hidden="true">
                          <Icon name="arrow-right" size={11} />
                        </span>
                      </button>
                    {/each}
                  </div>
                {/if}

              <!-- Card 5: Stranger Doorbell Knock Card -->
              {:else if entry.item.id === "knock-doorbell"}
                {#if knocks.length === 0}
                  <div class="card-empty">
                    <p>{m.cardKnockEmpty}</p>
                  </div>
                {:else}
                  <div class="knock-list" data-testid="knock-doorbell-list">
                    {#each knocks as k (k.knock_id)}
                      <div class="knock-row">
                        <div class="knock-info">
                          <span class="knock-sender">{k.sender_name} <code class="mono">({k.sender_org_id})</code></span>
                          <span class="knock-meta">{k.requested_surface_kind}:{k.requested_surface_id} · {k.requested_purpose}</span>
                        </div>
                        <div class="knock-actions">
                          <button type="button" class="btn btn-sm btn-ghost" onclick={() => void onDecideKnock?.(k.knock_id, "reject", k)}>{m.cardKnockReject}</button>
                          <button type="button" class="btn btn-sm btn-danger-outline" onclick={() => void onDecideKnock?.(k.knock_id, "block", k)}>{m.cardKnockBlock}</button>
                          <button type="button" class="btn btn-sm btn-secondary" onclick={() => void onDecideKnock?.(k.knock_id, "allow_guest_once", k)}>{m.cardKnockAllowOnce}</button>
                          <button type="button" class="btn btn-sm btn-primary" onclick={() => void onDecideKnock?.(k.knock_id, "promote_friend", k)}>{m.cardKnockPromoteFriend}</button>
                        </div>
                      </div>
                    {/each}
                  </div>
                {/if}

              <!-- Card 6: Cross-Node Async Transfers & Jobs Progress Card -->
              {:else if entry.item.id === "async-transfers"}
                {#if jobs.length === 0}
                  <div class="card-empty">
                    <p>{m.cardTransfersEmpty}</p>
                  </div>
                {:else}
                  <div class="jobs-list" data-testid="async-transfers-list">
                    {#each jobs.slice(0, 6) as job (job.job_id)}
                      <div class="job-item">
                        <div class="job-top">
                          <span class="job-target truncate">{job.target_summary}</span>
                          <span class="job-nums mono nums">
                            {job.progress.total_bytes
                              ? `${formatBytes(job.progress.bytes_done)} / ${formatBytes(job.progress.total_bytes)}`
                              : formatBytes(job.progress.bytes_done)}{job.progress.speed_bps > 0 ? ` · ${formatSpeed(job.progress.speed_bps)}` : ""}
                          </span>
                        </div>
                        <div class="job-bar">
                          <div class={["job-bar-fill", job.state === "completed" && "ok", (job.state === "failed" || job.state === "cancelled") && "danger"]} style="width: {jobPercent(job)}%"></div>
                        </div>
                        <div class="job-foot">
                          <span class="job-stage mono">{job.state} · {job.progress.stage}{#if job.progress.sha256} · {job.progress.sha256.slice(0, 19)}…{/if}</span>
                          {#if job.state === "queued" || job.state === "running" || job.state === "waiting_approval" || job.state === "verifying"}
                            <button type="button" class="btn btn-sm btn-ghost" onclick={() => void onCancelJob?.(job.job_id)}>
                              {m.cardTransfersCancel}
                            </button>
                          {/if}
                        </div>
                      </div>
                    {/each}
                  </div>
                {/if}

              <!-- Card 7: Tamper-Evident Audit Chain & Node Telemetry (library opt-in card) -->
              {:else if entry.item.id === "node-telemetry"}
                <div class={["telemetry-layout", entry.item.span === "wide" && "wide"]}>
                  <div class="telemetry-hero">
                    <div class="telemetry-hero-label">
                      <span class={["dot", audit.verified ? "dot-ok" : "dot-danger"]}></span>
                      <span>{m.cardTelemetryChainLabel}</span>
                    </div>
                    <div class="telemetry-hero-value nums">
                      <strong>{audit.total_events}</strong>
                      <span>{m.auditTotalUnit}</span>
                    </div>
                    <div class={["telemetry-chain-note", !audit.verified && "text-danger"]}>
                      {audit.verified ? m.auditVerified : m.auditBroken}
                    </div>
                  </div>

                  <div class="telemetry-facts">
                    <div class="telemetry-fact-row">
                      <span class="tf-label">{m.cardTelemetryRelayLabel}</span>
                      <span class="tf-val truncate">
                        {channelLabel}{#if relayHost && relayHost !== "-"} · <code class="mono">{relayHost}</code>{/if}
                      </span>
                    </div>
                    <div class="telemetry-fact-row">
                      <span class="tf-label">{m.cardTelemetrySessionsLabel}</span>
                      <span class="tf-val mono nums">{status.sessions.active_server_sessions}</span>
                    </div>

                    <div class="telemetry-action-row">
                      <button
                        type="button"
                        class={[
                          "btn",
                          "btn-sm",
                          killActive ? "btn-danger-solid" : "btn-danger-outline",
                        ]}
                        disabled={busyKill}
                        onclick={() => void onResumeNode()}
                      >
                        <Icon name={killActive ? "play" : "pause"} size={11} />
                        <span>{killActive ? m.killSwitchResume : m.killSwitchEngage}</span>
                      </button>
                    </div>
                  </div>
                </div>
              {/if}
            </OverviewCard>
          {/each}
        </div>
      {/if}
    </section>
  </section>
</div>

<!-- Audit Detail Slide-Over -->
<DetailSheet
  open={activeAuditRow !== null}
  title={m.auditDetailTitle}
  closeLabel={m.sheetClose}
  onClose={() => (selectedAuditSeq = null)}
>
  {#if activeAuditRow}
    <AuditDetailContent row={activeAuditRow} {locale} {m} />
  {/if}
</DetailSheet>

<!-- Peer Detail Slide-Over (Unified with AccessWorkspace) -->
<DetailSheet
  open={activePeer !== null}
  title={m.deviceDetailTitle}
  closeLabel={m.sheetClose}
  onClose={() => (selectedPeerOrgId = null)}
>
  {#if activePeer}
    <PeerDetailContent
      peer={activePeer}
      {locale}
      {m}
      onUpdatePolicy={onUpdatePeerPolicy}
    />
  {/if}

  {#snippet footer()}
    {#if activePeer}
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

<!-- Compute Template Detail Slide-Over (from boundary-bay card) -->
<DetailSheet
  open={activeComputeJob !== null}
  title={m.capComputeDetailTitle}
  closeLabel={m.sheetClose}
  onClose={() => (selectedComputeJobId = null)}
>
  {#if activeComputeJob}
    <ComputeDetailContent job={activeComputeJob} {m} />
  {/if}
</DetailSheet>

<style>
  .canvas-scroll {
    height: 100%;
    overflow-y: auto;
    scrollbar-gutter: stable;
  }

  .overview-canvas {
    max-width: 920px;
    margin: 0 auto;
    padding: 28px 28px 40px;
    display: flex;
    flex-direction: column;
    gap: 20px;
  }

  /* ── Top Scalable Multi-Device Topology Card ── */
  .topo-card {
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    overflow: hidden;
  }

  .topo-card.paused {
    box-shadow: 0 0 0 1px var(--accent-line), 0 1px 4px rgba(20, 24, 32, 0.04);
  }

  .topo-eyebrow {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 10px 18px;
    border-bottom: 1px solid var(--line-soft);
    background: var(--surface-subtle);
  }

  .topo-summary {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .circle-micro {
    margin-left: 6px;
    padding: 1px 6px;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 500;
    background: var(--rail);
    color: var(--ink-2);
  }

  .circle-micro.guest {
    background: var(--warn-soft);
    color: var(--warn);
  }

  :global(.topo-path.circle-friend) {
    stroke-width: 1.15;
  }

  :global(.topo-path.circle-guest) {
    stroke-width: 1.1;
    stroke-dasharray: 4 3;
  }

  :global(.topo-flow-pulse.transfer-active) {
    stroke: var(--ok);
    stroke-width: 2;
  }

  .knock-live-card {
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: 0 0 0 1px var(--warn-soft), var(--shadow-card);
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .knock-live-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .knock-live-title {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-body);
    font-weight: var(--weight-title);
    color: var(--ink);
  }

  .knock-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .knock-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .knock-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .knock-sender {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .knock-meta {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .knock-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .jobs-list {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .job-item {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .job-top,
  .job-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .job-target {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink);
    min-width: 0;
  }

  .job-nums,
  .job-stage {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .job-bar {
    height: 4px;
    border-radius: 999px;
    background: var(--rail);
    overflow: hidden;
  }

  .job-bar-fill {
    height: 100%;
    border-radius: 999px;
    background: var(--ink);
    transition: width 180ms var(--ease-out-quint);
  }

  .job-bar-fill.ok {
    background: var(--ok);
  }

  .job-bar-fill.danger {
    background: var(--accent);
  }

  .topo-eyebrow-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex: none;
  }

  .eyebrow-toggle {
    color: var(--muted);
  }

  .topo-stage {
    position: relative;
    display: grid;
    grid-template-columns: minmax(196px, 232px) minmax(180px, 1fr) minmax(180px, 218px);
    align-items: center;
    padding: 18px 20px;
    overflow: hidden;
  }

  /* Drafting Dot-Grid Loupe (revealed under pointer only) */
  .topo-dot-grid {
    position: absolute;
    inset: 0;
    pointer-events: none;
    z-index: 0;
    background-image: radial-gradient(circle, var(--loupe-dot) 1px, transparent 1px);
    background-size: 16px 16px;
    opacity: 0;
    -webkit-mask-image: radial-gradient(
      220px circle at var(--mx, -400px) var(--my, -400px),
      black,
      transparent 75%
    );
    mask-image: radial-gradient(
      220px circle at var(--mx, -400px) var(--my, -400px),
      black,
      transparent 75%
    );
    transition: opacity 220ms var(--ease-out-quart);
  }

  .topo-stage:global([data-pointer-hover="true"]) .topo-dot-grid {
    opacity: 1;
  }

  .topo-left-col {
    position: relative;
    z-index: 1;
    display: flex;
    flex-direction: column;
    justify-content: center;
    gap: 8px;
    min-width: 0;
  }

  .topo-empty-node {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    height: 52px;
    padding: 0 12px;
    border-radius: var(--radius-lg);
    border: 1px dashed var(--line-strong);
    background: var(--surface-subtle);
    text-align: left;
  }

  .topo-empty-node:hover {
    background: var(--hover);
    border-color: var(--focus-border);
  }

  .empty-node-icon {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
    color: var(--muted);
    display: grid;
    place-items: center;
    flex: none;
  }

  .topo-peer-node,
  .topo-cluster-node {
    display: flex;
    align-items: center;
    gap: 9px;
    width: 100%;
    height: 48px;
    padding: 0 11px;
    border-radius: var(--radius-lg);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    text-align: left;
    min-width: 0;
  }

  .topo-peer-node:hover,
  .topo-peer-node.active-hover,
  .topo-cluster-node:hover,
  .topo-cluster-node.active-hover {
    background: var(--hover);
    box-shadow: inset 0 0 0 1px var(--line-strong);
  }

  .topo-cluster-node {
    background: var(--rail);
  }

  .cluster-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 24px;
    height: 20px;
    padding: 0 6px;
    border-radius: 999px;
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line-strong);
    font-size: 11px;
    font-weight: var(--weight-title);
    color: var(--ink);
    flex: none;
  }

  .node-chevron {
    display: inline-flex;
    align-items: center;
    color: var(--faint);
    opacity: 0;
    transform: translateX(0);
    transition: opacity 140ms var(--ease-out-quint), transform 160ms var(--ease-out-quint),
      color 140ms var(--ease-out-quint);
    flex: none;
  }

  .topo-peer-node:hover .node-chevron,
  .topo-peer-node:focus-visible .node-chevron {
    opacity: 1;
    color: var(--ink-2);
    transform: translateX(2px);
  }

  .node-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    flex: 1;
  }

  .node-copy.right-align {
    text-align: right;
  }

  .node-title {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .node-sub {
    font-size: var(--text-meta);
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* Center Bézier SVG & Relay Hub */
  .topo-center-track {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    min-width: 0;
  }

  .topo-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
    overflow: visible;
  }

  .topo-path {
    fill: none;
    stroke: var(--line-strong);
    stroke-width: 1.25;
    transition: stroke 180ms var(--ease-out-quint), stroke-width 180ms var(--ease-out-quint),
      opacity 180ms var(--ease-out-quint);
  }

  .topo-path.cluster-strand {
    stroke-opacity: 0.72;
  }

  .topo-path.idle-dashed {
    stroke-dasharray: 4 4;
    stroke-opacity: 0.75;
  }

  .topo-path.paused {
    stroke: var(--accent);
    stroke-opacity: 0.55;
    stroke-dasharray: 4 4;
  }

  .topo-path.lit-ok {
    stroke: var(--ok);
    stroke-width: 1.75;
    stroke-opacity: 0.92;
    opacity: 1;
  }

  .topo-path.lit-ink {
    stroke: var(--ink);
    stroke-width: 1.65;
    stroke-opacity: 0.8;
    opacity: 1;
  }

  .topo-path.dimmed {
    opacity: 0.3;
  }

  .topo-trunk {
    stroke: var(--line-strong);
    stroke-width: 1.35;
  }

  .topo-trunk.paused {
    stroke: var(--accent);
    stroke-opacity: 0.55;
    stroke-dasharray: 4 4;
  }

  .topo-flow-pulse {
    stroke: var(--ok);
    stroke-width: 1.6;
    stroke-opacity: 0.55;
    stroke-linecap: round;
    stroke-dasharray: 24 160;
    stroke-dashoffset: 184;
    animation: topo-glide 3.8s linear infinite;
  }

  .topo-event-sweep {
    stroke: var(--ink);
    stroke-width: 1.75;
    stroke-opacity: 0.6;
    stroke-linecap: round;
    stroke-dasharray: 36 160;
    stroke-dashoffset: 196;
    animation: topo-sweep-once 680ms var(--ease-out-quart) backwards;
  }

  @keyframes topo-glide {
    from {
      stroke-dashoffset: 184;
    }
    to {
      stroke-dashoffset: 0;
    }
  }

  @keyframes topo-sweep-once {
    from {
      stroke-dashoffset: 196;
      stroke-opacity: 0.7;
    }
    to {
      stroke-dashoffset: -12;
      stroke-opacity: 0;
    }
  }

  .relay-hub {
    position: relative;
    z-index: 2;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 6px 12px;
    border-radius: 999px;
    background: var(--surface);
    box-shadow: var(--shadow-card);
    font-size: var(--text-meta);
    color: var(--ink-2);
    max-width: calc(100% - 16px);
    cursor: default;
  }

  .relay-hub.danger {
    background: var(--accent-soft);
    box-shadow: 0 0 0 1px var(--accent-line);
    color: var(--accent);
  }

  .hub-copy {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .channel-label {
    font-weight: var(--weight-medium);
    white-space: nowrap;
  }

  .channel-host {
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 120px;
  }

  /* Right Local Node */
  .topo-right-col {
    position: relative;
    z-index: 1;
    display: flex;
    justify-content: flex-end;
    min-width: 0;
  }

  .topo-local-node {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 8px 10px;
    border-radius: var(--radius-lg);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    min-width: 0;
  }

  .topo-local-node:hover {
    background: var(--hover);
    box-shadow: inset 0 0 0 1px var(--line-strong);
  }

  .node-icon-ring {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
    color: var(--ink-2);
    display: grid;
    place-items: center;
    flex: none;
  }

  .node-icon-ring.local {
    background: var(--ok-soft);
    box-shadow: inset 0 0 0 1px color-mix(in oklab, var(--ok) 22%, transparent);
    color: var(--ok);
  }

  .node-icon-ring.paused {
    background: var(--accent-soft);
    box-shadow: inset 0 0 0 1px var(--accent-line);
    color: var(--accent);
  }

  /* Expandable Fleet Matrix (5-50+ devices) */
  .fleet-panel {
    position: relative;
    z-index: 1;
    border-top: 1px solid var(--line);
    background: var(--surface-subtle);
    padding: 12px 18px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .fleet-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .fleet-search {
    display: flex;
    align-items: center;
    gap: 7px;
    height: 28px;
    flex: 1;
    min-width: 180px;
    max-width: 280px;
    padding: 0 9px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line-strong);
    color: var(--faint);
    transition: box-shadow 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .fleet-search:focus-within {
    box-shadow: inset 0 0 0 1px var(--focus-border), 0 0 0 3px var(--focus-ring);
    color: var(--ink-2);
  }

  .fleet-search-input {
    border: 0;
    background: transparent;
    color: var(--ink);
    font-size: var(--text-sub);
    width: 100%;
  }

  .fleet-search-input::placeholder {
    color: var(--faint);
  }

  .fleet-filters {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .fleet-pill {
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    font-size: var(--text-meta);
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .fleet-pill:hover {
    color: var(--ink);
  }

  .fleet-pill.active {
    background: var(--surface);
    color: var(--ink);
    font-weight: var(--weight-medium);
    box-shadow: var(--shadow-active-nav);
  }

  .fleet-grid-scroll {
    max-height: 228px;
    overflow-y: auto;
    scrollbar-gutter: stable;
    padding-right: 2px;
  }

  .fleet-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
    gap: 8px;
  }

  .fleet-card {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
    text-align: left;
    min-width: 0;
    transition: background-color 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint);
  }

  .fleet-card:hover {
    background: var(--hover);
    box-shadow: inset 0 0 0 1px var(--line-strong);
  }

  .fleet-card-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    flex: 1;
  }

  .fleet-card-name {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .fleet-card-meta {
    font-size: 11px;
    color: var(--muted);
  }

  .fleet-card-arrow {
    display: inline-flex;
    align-items: center;
    color: var(--faint);
    opacity: 0;
    transform: translateX(0);
    transition: opacity 140ms var(--ease-out-quint), transform 160ms var(--ease-out-quint),
      color 140ms var(--ease-out-quint);
    flex: none;
  }

  .fleet-card:hover .fleet-card-arrow {
    opacity: 1;
    color: var(--ink-2);
    transform: translateX(2px);
  }

  .fleet-empty {
    padding: 18px 8px;
    text-align: center;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .topo-paused-bar {
    position: relative;
    z-index: 1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 10px 20px;
    background: var(--accent-soft);
    border-top: 1px solid var(--accent-line);
  }

  .paused-notice {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--accent);
  }

  /* ── Approval Focus Morph Card ── */
  .approval-focus-card {
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: 0 0 0 1px var(--line-strong), 0 10px 30px rgba(15, 20, 30, 0.06);
    overflow: hidden;
    animation: focus-enter 220ms var(--ease-out-quart) backwards;
  }

  @keyframes focus-enter {
    from {
      opacity: 0;
      transform: translateY(-6px) scale(0.992);
    }
    to {
      opacity: 1;
      transform: translateY(0) scale(1);
    }
  }

  .approval-rail {
    height: 2px;
    width: 100%;
    background: var(--line-soft);
  }

  .approval-fill {
    height: 100%;
    background: var(--ink);
    transition: width 120ms linear, background-color 200ms ease;
  }

  .approval-fill.danger {
    background: var(--accent);
  }

  .approval-body {
    padding: 20px 22px 18px;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .approval-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    flex-wrap: wrap;
  }

  .approval-top-left,
  .approval-top-right {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }

  .approval-state-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--warn-soft);
    color: var(--warn);
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
  }

  .approval-state-pill.danger {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .approval-switcher {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .switch-pill {
    padding: 2px 8px;
    border-radius: 999px;
    font-size: var(--text-meta);
    color: var(--muted);
    background: var(--rail);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .switch-pill.active {
    background: var(--ink);
    color: var(--surface);
    font-weight: var(--weight-medium);
  }

  .approval-status-text {
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .approval-timer {
    font-size: var(--text-body);
    font-weight: 600;
    color: var(--ink);
  }

  .approval-headline h2 {
    margin: 0;
    font-size: var(--text-title);
    color: var(--ink);
  }

  .approval-scope {
    margin: 4px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .approval-meta {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--space-3);
    margin: 0;
    padding: 12px 0;
    border-top: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
  }

  .meta-cell {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .meta-cell dt {
    margin: 0;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .meta-cell dd {
    margin: 0;
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
    overflow-wrap: anywhere;
  }

  .param-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .param-box-label {
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--muted);
  }

  .param-list {
    margin: 0;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .param-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: var(--space-3);
    font-size: var(--text-sub);
  }

  .param-row dt {
    color: var(--muted);
    flex: none;
  }

  .param-row dd {
    margin: 0;
    color: var(--ink);
    text-align: right;
    overflow-wrap: anywhere;
  }

  .tech-wrap {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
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

  .inline-error {
    padding: 8px 12px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent-line);
    font-size: var(--text-sub);
  }

  .approval-footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 14px 22px;
    background: var(--surface-subtle);
    border-top: 1px solid var(--line);
  }

  .shortcut-hint {
    font-size: var(--text-meta);
    color: var(--faint);
  }

  .approval-actions {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }

  /* ── Modular Spatial Card Deck (12-column dense container) ── */
  .deck-zone {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .deck-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 0 2px;
  }

  .deck-bar-left {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .deck-bar-title {
    font-size: var(--text-sub);
    font-weight: var(--weight-title);
    color: var(--ink-2);
    letter-spacing: -0.01em;
  }

  .deck-bar-count {
    font-size: var(--text-meta);
    color: var(--faint);
  }

  .saving-inline {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .deck-bar-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .deck-customize-btn {
    color: var(--muted);
  }

  .card-library {
    padding: 12px 14px;
    border-radius: var(--radius-lg);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .library-hint {
    margin: 0;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .library-chips {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
    gap: 8px;
  }

  .library-chip {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
    text-align: left;
    transition: background-color 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint);
  }

  .library-chip:hover {
    background: var(--hover);
  }

  .library-chip.active {
    background: var(--selected-neutral);
    box-shadow: inset 0 0 0 1px var(--ink);
  }

  .library-chip-icon {
    width: 20px;
    height: 20px;
    border-radius: 6px;
    background: var(--rail);
    color: var(--muted);
    display: grid;
    place-items: center;
    flex: none;
  }

  .library-chip.active .library-chip-icon {
    background: var(--ink);
    color: var(--surface);
  }

  .library-chip-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .library-chip-title {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .library-chip-desc {
    font-size: 11px;
    color: var(--muted);
    line-height: 1.35;
  }

  .deck-empty-box {
    padding: 28px 20px;
    border-radius: var(--radius-xl);
    border: 1px dashed var(--line-strong);
    background: var(--surface-subtle);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    text-align: center;
  }

  .deck-empty-box p {
    margin: 0;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .card-deck-grid {
    display: grid;
    grid-template-columns: repeat(12, minmax(0, 1fr));
    gap: 16px;
    grid-auto-flow: dense;
    align-items: stretch;
  }

  .col-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    line-height: 1;
    color: var(--muted);
    padding: 4px 6px;
    border-radius: var(--radius-sm);
    white-space: nowrap;
    flex: none;
    transition: color 140ms var(--ease-out-quint), background-color 140ms var(--ease-out-quint);
  }

  .col-link:hover {
    color: var(--ink);
    background: var(--hover);
  }

  .link-arrow {
    display: inline-flex;
    align-items: center;
    transition: transform 160ms var(--ease-out-quint);
  }

  .col-link:hover .link-arrow {
    transform: translateX(2px);
  }

  .card-empty {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    text-align: center;
    padding: 18px 10px;
  }

  .card-empty p {
    margin: 0;
    font-size: var(--text-sub);
    color: var(--muted);
    line-height: var(--leading-body);
  }

  /* ── Card 1: Local AI Agents Tactile Tile Matrix ── */
  .agent-tile-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(175px, 1fr));
    gap: 9px;
  }

  .agent-tile-grid.wide {
    grid-template-columns: repeat(auto-fill, minmax(200px, 1fr));
  }

  .agent-tile {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 8px;
    padding: 10px 11px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line-soft);
    min-width: 0;
    overflow: hidden;
    transition: background-color 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint);
  }

  .agent-tile:hover {
    background: var(--hover);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .agent-tile.muted {
    opacity: 0.78;
  }

  .agent-tile-top {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    align-items: center;
    gap: 8px;
    min-width: 0;
    width: 100%;
  }

  .agent-tile-title-row {
    display: flex;
    align-items: center;
    gap: 7px;
    flex: 1 1 0;
    min-width: 0;
    overflow: hidden;
  }

  .agent-tile-name {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
    min-width: 0;
  }

  .agent-tile-meta {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-wrap: wrap;
    min-width: 0;
    min-height: 18px;
  }

  .meta-mono {
    font-size: 11px;
    color: var(--faint);
    max-width: 100%;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .micro-tag {
    font-size: 11px;
    font-weight: var(--weight-medium);
    color: var(--muted);
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    background: var(--rail);
    white-space: nowrap;
    flex: none;
  }

  .micro-tag.warn {
    color: var(--warn);
    background: var(--warn-soft);
  }

  /* ── Card 2: Live Security Pulse (3px ratio bar + 1px timeline) ── */
  .pulse-ratio-wrap {
    display: flex;
    flex-direction: column;
    gap: 6px;
    margin-bottom: 10px;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--line-soft);
  }

  .pulse-ratio-bar {
    display: flex;
    height: 3px;
    width: 100%;
    border-radius: 999px;
    overflow: hidden;
    background: var(--rail);
    gap: 1.5px;
  }

  .ratio-seg {
    height: 100%;
    border-radius: 999px;
    min-width: 4px;
  }

  .ratio-seg.ok {
    background: var(--ok);
  }

  .ratio-seg.danger {
    background: var(--accent);
  }

  .ratio-seg.neutral {
    background: var(--faint);
  }

  .pulse-ratio-legend {
    display: flex;
    align-items: center;
    gap: 12px;
    font-size: 11px;
    color: var(--muted);
  }

  .pulse-ratio-legend span {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  .pulse-timeline {
    position: relative;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .pulse-timeline::before {
    content: "";
    position: absolute;
    left: 11px;
    top: 20px;
    bottom: 20px;
    width: 1px;
    background: var(--line);
    pointer-events: none;
  }

  .pulse-row {
    position: relative;
    display: grid;
    grid-template-columns: 22px minmax(0, 1fr) auto;
    align-items: center;
    gap: 8px;
    min-height: 40px;
    width: 100%;
    padding: 5px 8px 5px 0;
    border-radius: var(--radius-md);
    text-align: left;
    transition: background-color 140ms var(--ease-out-quint);
  }

  .pulse-row:hover {
    background: var(--hover);
  }

  .pulse-row.row-sse-new {
    animation: sse-row-enter 220ms var(--ease-out-quint) backwards,
      sse-hairline-fade 900ms var(--ease-out-quart);
  }

  @keyframes sse-row-enter {
    from {
      opacity: 0;
      transform: translateY(-4px);
    }
    to {
      opacity: 1;
      transform: translateY(0);
    }
  }

  @keyframes sse-hairline-fade {
    0% {
      box-shadow: inset 2px 0 0 var(--ok);
      background-color: var(--ok-soft);
    }
    100% {
      box-shadow: inset 2px 0 0 transparent;
      background-color: transparent;
    }
  }

  .pulse-rail-cell {
    display: flex;
    align-items: center;
    justify-content: center;
    position: relative;
    z-index: 1;
  }

  .pulse-dot {
    box-shadow: 0 0 0 3px var(--surface);
  }

  .pulse-row:hover .pulse-dot {
    box-shadow: 0 0 0 3px var(--hover);
  }

  .pulse-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .pulse-title {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .pulse-source {
    font-size: 11px;
    color: var(--muted);
  }

  .pulse-trailing {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    flex: none;
  }

  .pulse-time {
    font-size: var(--text-meta);
    color: var(--faint);
  }

  .pulse-arrow {
    display: inline-flex;
    align-items: center;
    color: var(--faint);
    opacity: 0;
    transform: translateX(0);
    transition: opacity 140ms var(--ease-out-quint), transform 160ms var(--ease-out-quint),
      color 140ms var(--ease-out-quint);
  }

  .pulse-row:hover .pulse-arrow {
    opacity: 1;
    color: var(--ink-2);
    transform: translateX(2px);
  }

  /* ── Card 3: Shared Boundaries & Compute Dual-Bay Card ── */
  .boundary-stack {
    display: flex;
    flex-direction: column;
    gap: 12px;
    flex: 1;
  }

  .boundary-bay-sec {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .boundary-bay-sec.lower {
    padding-top: 12px;
    border-top: 1px solid var(--line-soft);
  }

  .bay-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }

  .bay-label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
  }

  .bay-status {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    color: var(--muted);
  }

  .folder-chip-dock {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }

  .folder-chip {
    display: inline-flex;
    align-items: center;
    height: 24px;
    padding: 0 9px;
    border-radius: var(--radius-sm);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .folder-chip:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .bay-empty-btn {
    align-self: flex-start;
    font-size: var(--text-sub);
    color: var(--muted);
    padding: 4px 0;
    transition: color 140ms var(--ease-out-quint);
  }

  .bay-empty-btn:hover {
    color: var(--ink);
  }

  .compute-capsule-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .compute-capsule {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 10px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line-soft);
    text-align: left;
    transition: background-color 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint);
  }

  .compute-capsule:hover {
    background: var(--hover);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .compute-capsule-main {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .compute-id {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .compute-dev {
    font-size: 11px;
    color: var(--muted);
  }

  .compute-capsule-arrow {
    display: inline-flex;
    align-items: center;
    color: var(--faint);
    transition: transform 160ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
    flex: none;
  }

  .compute-capsule:hover .compute-capsule-arrow {
    color: var(--ink-2);
    transform: translateX(2px);
  }

  /* ── Card 4: Trusted Devices Compact Badge Grid ── */
  .peers-empty-cta {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 8px 14px;
    border-radius: var(--radius-md);
    border: 1px dashed var(--line-strong);
    color: var(--muted);
    font-size: var(--text-sub);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .peers-empty-cta:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .peers-badge-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }

  .peers-badge-grid.wide {
    grid-template-columns: repeat(auto-fill, minmax(195px, 1fr));
  }

  .peer-badge-card {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 9px 10px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line-soft);
    text-align: left;
    min-width: 0;
    transition: background-color 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint);
  }

  .peer-badge-card:hover,
  .peer-badge-card.active-link {
    background: var(--hover);
    box-shadow: inset 0 0 0 1px var(--line-strong);
  }

  .peer-dot-live {
    animation: peer-dot-breath 3s var(--ease-out-quart) infinite;
  }

  @keyframes peer-dot-breath {
    0%,
    100% {
      opacity: 1;
    }
    50% {
      opacity: 0.5;
    }
  }

  .peer-badge-copy {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
    flex: 1;
  }

  .peer-badge-name {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .peer-badge-meta {
    font-size: 11px;
    color: var(--muted);
  }

  .peer-badge-arrow {
    display: inline-flex;
    align-items: center;
    color: var(--faint);
    opacity: 0;
    transform: translateX(0);
    transition: opacity 140ms var(--ease-out-quint), transform 160ms var(--ease-out-quint),
      color 140ms var(--ease-out-quint);
    flex: none;
  }

  .peer-badge-card:hover .peer-badge-arrow {
    opacity: 1;
    color: var(--ink-2);
    transform: translateX(2px);
  }

  /* ── Card 5: Audit Chain & Node Telemetry Instrument ── */
  .telemetry-layout {
    display: flex;
    flex-direction: column;
    gap: 12px;
    flex: 1;
  }

  .telemetry-layout.wide {
    display: grid;
    grid-template-columns: minmax(180px, 0.9fr) minmax(0, 1.3fr);
    gap: 18px;
    align-items: center;
  }

  .telemetry-hero {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 12px 14px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line-soft);
  }

  .telemetry-hero-label {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .telemetry-hero-value {
    display: flex;
    align-items: baseline;
    gap: 6px;
  }

  .telemetry-hero-value strong {
    font-size: 28px;
    font-weight: var(--weight-title);
    letter-spacing: -0.03em;
    line-height: 1.1;
    color: var(--ink);
  }

  .telemetry-hero-value span {
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .telemetry-chain-note {
    font-size: 11px;
    color: var(--ok);
    font-weight: var(--weight-medium);
  }

  .telemetry-facts {
    display: flex;
    flex-direction: column;
    gap: 8px;
    min-width: 0;
  }

  .telemetry-fact-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: var(--text-sub);
    padding-bottom: 6px;
    border-bottom: 1px solid var(--line-soft);
  }

  .tf-label {
    color: var(--muted);
    flex: none;
  }

  .tf-val {
    color: var(--ink);
    font-weight: var(--weight-medium);
    min-width: 0;
    text-align: right;
  }

  .telemetry-action-row {
    display: flex;
    justify-content: flex-end;
    padding-top: 2px;
  }

  .truncate {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .text-danger {
    color: var(--accent) !important;
  }

  @media (prefers-reduced-motion: reduce) {
    .topo-dot-grid {
      display: none !important;
    }
  }

  @media (max-width: 780px) {
    .topo-stage {
      grid-template-columns: 1fr;
      gap: 12px;
    }
    .topo-center-track {
      height: 44px !important;
    }
    .topo-svg {
      display: none;
    }
    .topo-center-track::before {
      content: "";
      position: absolute;
      left: 50%;
      top: 0;
      bottom: 0;
      width: 1px;
      background: var(--line-strong);
      transform: translateX(-50%);
      pointer-events: none;
    }
    .topo-card.paused .topo-center-track::before {
      background: transparent;
      border-left: 1px dashed var(--accent);
    }
    .peers-badge-grid {
      grid-template-columns: 1fr;
    }
    .telemetry-layout.wide {
      grid-template-columns: 1fr;
    }
  }
</style>
