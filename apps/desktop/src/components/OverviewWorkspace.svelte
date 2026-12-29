<script lang="ts">
  import AuditDetailContent from "./AuditDetailContent.svelte";
  import Collapsible from "./Collapsible.svelte";
  import DetailSheet from "./DetailSheet.svelte";
  import Icon from "./Icon.svelte";
  import Tooltip from "./Tooltip.svelte";
  import {
    formatApprovalView,
    formatClockTime,
    formatCountdown,
    formatPeerDisplayName,
    formatRelayHost,
    humanizeAuditRow,
    inferRelayMode,
  } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type {
    AgentsResponse,
    AppLocale,
    AuditEventRow,
    AuditResponse,
    ComputeResponse,
    NodeStatusResponse,
    PendingApproval,
    SseConnectionState,
    StartupMode,
    SurfacesResponse,
    TrustedPeer,
  } from "../types/a2a";

  interface Props {
    status: NodeStatusResponse;
    nodeLabel: string;
    approvals: PendingApproval[];
    approvalSyncedAtMs: number;
    peers: TrustedPeer[];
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
    onDismissExpired: (approvalId: string) => void;
    onResumeNode: () => Promise<void>;
    onSaveAgents: (selectedIds: string[], defaultAgent: string, workdir: string) => Promise<void>;
    onOpenAccess: () => void;
    onOpenAudit: () => void;
  }

  let {
    status,
    nodeLabel,
    approvals,
    approvalSyncedAtMs,
    peers,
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
    onDismissExpired,
    onResumeNode,
    onSaveAgents,
    onOpenAccess,
    onOpenAudit,
  }: Props = $props();

  let selectedApprovalId = $state<string | null>(null);
  let showTechPayload = $state(false);
  let submittingId = $state<string | null>(null);
  let submitError = $state<string | null>(null);
  let nowMs = $state(Date.now());
  let selectedAuditSeq = $state<number | null>(null);
  let togglingAgentId = $state<string | null>(null);

  let killActive = $derived(status.kill_switch.active);
  let relayMode = $derived(inferRelayMode(relayUrl, managedRelayRunning, configuredRelayMode));
  let relayHost = $derived(formatRelayHost(relayUrl));

  let enabledCapCount = $derived(
    agents.agents.filter((a) => a.selected).length +
      surfaces.surface_roots.length +
      compute.jobs.length,
  );

  let remoteSubtitle = $derived.by(() => {
    if (peers.length === 0) return m.topoRemoteEmpty;
    const primary = formatPeerDisplayName(peers[0], locale);
    if (peers.length === 1) return primary;
    return `${primary} · ${peers.length} ${m.topoRemoteCountSuffix}`;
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

  function onWindowKeydown(e: KeyboardEvent) {
    if (
      shortcutsDisabled ||
      activeAuditRow !== null ||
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

    <!-- Top Visual Anchor: Architectural End-to-End Topology Strip -->
    <div class={["topo-card", killActive && "paused"]} data-testid="overview-topology">
      <div class="topo-diagram">
        <!-- Left endpoint: Remote trusted peers -->
        <button type="button" class="topo-node left" onclick={onOpenAccess}>
          <span class="node-icon-ring">
            <Icon name="devices" size={16} />
          </span>
          <span class="node-copy">
            <span class="node-title">{m.topoRemoteTitle}</span>
            <span class="node-sub nums">{remoteSubtitle}</span>
          </span>
        </button>

        <!-- Center architectural SVG link & encrypted channel pill -->
        <div class="topo-link-track" aria-hidden="true">
          <svg
            class="topo-svg"
            viewBox="0 0 320 32"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <line
              x1="4"
              y1="16"
              x2="316"
              y2="16"
              class={["topo-base-line", killActive && "dashed"]}
            />
            {#if !killActive}
              <line
                x1="4"
                y1="16"
                x2="316"
                y2="16"
                class="topo-flow-pulse"
              />
              {#if auditPulseSeq > 0}
                {#key auditPulseSeq}
                  <line
                    x1="4"
                    y1="16"
                    x2="316"
                    y2="16"
                    class="topo-event-sweep"
                  />
                {/key}
              {/if}
            {/if}
          </svg>

          <div class={["channel-pill", channelTone]}>
            <span
              class={[
                "dot",
                channelTone === "ok" && "dot-ok",
                channelTone === "danger" && "dot-danger",
                channelTone === "warn" && "dot-warn",
              ]}
            ></span>
            <span class="channel-label">{channelLabel}</span>
            {#if relayHost && relayHost !== "-" && !killActive}
              <span class="channel-host mono">{relayHost}</span>
            {/if}
          </div>
        </div>

        <!-- Right endpoint: Local node -->
        <button type="button" class="topo-node right" onclick={onOpenAccess}>
          <span class="node-copy right-align">
            <span class="node-title">{nodeLabel}</span>
            <span class="node-sub nums">{localSubtitle}</span>
          </span>
          <span class={["node-icon-ring", killActive ? "paused" : "local"]}>
            <Icon name="overview" size={16} />
          </span>
        </button>
      </div>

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
      <article class="approval-focus-card" aria-label={m.approvalFocusTitle}>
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

    <!-- Lower Minimal 2-Column Workbench (1.35fr recent activity | 1fr quick capabilities) -->
    <div class="workbench-grid">
      <!-- Left Column: Recent Activity -->
      <section class="bench-col" aria-label={m.overviewRecentTitle}>
        <div class="col-head">
          <h2 class="col-title">{m.overviewRecentTitle}</h2>
          <button type="button" class="col-link" onclick={onOpenAudit}>
            <span>{m.overviewViewAllAudit}</span>
            <Icon name="arrow-right" size={12} />
          </button>
        </div>

        <div class="hairline-list">
          {#if recentAudit.length === 0}
            <p class="empty-copy">{m.overviewRecentEmpty}</p>
          {:else}
            {#each recentAudit as entry (entry.row.sequence)}
              <button
                type="button"
                class={["activity-row", entry.row.isNew && "row-sse-new"]}
                onclick={() => (selectedAuditSeq = entry.row.sequence)}
              >
                <span class="act-time mono nums">
                  {formatClockTime(entry.row.event.occurred_at)}
                </span>
                <span class={["dot", dotToneClass(entry.h.tone)]}></span>
                <span class="act-title truncate">{entry.h.title}</span>
                <span class="act-source truncate">{entry.h.sourceName}</span>
              </button>
            {/each}
          {/if}
        </div>
      </section>

      <!-- Right Column: Local Capability Quick Switches -->
      <section class="bench-col" aria-label={m.overviewQuickCapsTitle}>
        <div class="col-head">
          <h2 class="col-title">{m.overviewQuickCapsTitle}</h2>
          {#if togglingAgentId}
            <span class="saving-inline">{m.capSaving}</span>
          {/if}
        </div>

        <div class="hairline-list">
          {#if quickAgentRows.length === 0 && surfaces.surface_roots.length === 0}
            <p class="empty-copy">{m.overviewQuickCapsEmpty}</p>
          {:else}
            {#each quickAgentRows as entry (entry.agent.id)}
              <div class="quick-cap-row">
                <div class="quick-cap-info">
                  <span class="quick-cap-name truncate">
                    {entry.agent.display_name || entry.agent.id}
                  </span>
                  {#if agents.default_agent === entry.agent.id && entry.agent.selected}
                    <span class="micro-tag">{m.capDefaultTag}</span>
                  {/if}
                  {#if entry.unavailable}
                    <span class="micro-tag warn">{m.capAgentUnavailable}</span>
                  {:else if !entry.agent.installed}
                    <span class="micro-tag">{m.capAgentMissing}</span>
                  {/if}
                </div>

                <Tooltip
                  text={entry.unavailable ? m.capAgentUnavailableHint : ""}
                  placement="left"
                  disabled={!entry.unavailable}
                >
                  <button
                    type="button"
                    role="switch"
                    aria-checked={entry.agent.selected}
                    aria-label={entry.agent.display_name || entry.agent.id}
                    disabled={entry.toggleDisabled}
                    class="switch"
                    onclick={() => void handleQuickToggleAgent(entry.agent.id, !entry.agent.selected)}
                  >
                    <span class="switch-thumb"></span>
                  </button>
                </Tooltip>
              </div>
            {/each}

            {#if surfaces.surface_roots.length > 0}
              <button type="button" class="quick-folders-row" onclick={onOpenAccess}>
                <span class="folders-left">
                  <Icon name="folder" size={13} />
                  <span>{m.overviewFoldersSummary}</span>
                </span>
                <span class="folders-chips">
                  {#each surfaces.surface_roots.slice(0, 2) as root}
                    <span class="micro-tag">{folderBasename(root)}</span>
                  {/each}
                  {#if surfaces.surface_roots.length > 2}
                    <span class="micro-tag nums">+{surfaces.surface_roots.length - 2}</span>
                  {/if}
                </span>
              </button>
            {/if}
          {/if}
        </div>

        <div class="col-foot">
          <button type="button" class="col-link" onclick={onOpenAccess}>
            <span>{m.overviewManageAccess}</span>
            <Icon name="arrow-right" size={12} />
          </button>
        </div>
      </section>
    </div>
  </section>
</div>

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

<style>
  .canvas-scroll {
    height: 100%;
    overflow-y: auto;
  }

  .overview-canvas {
    max-width: 860px;
    margin: 0 auto;
    padding: 32px 28px 36px;
    display: flex;
    flex-direction: column;
    gap: 24px;
  }

  /* Minimal architectural end-to-end topology strip */
  .topo-card {
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    overflow: hidden;
  }

  .topo-card.paused {
    box-shadow: 0 0 0 1px var(--accent-line), 0 1px 4px rgba(20, 24, 32, 0.04);
  }

  .topo-diagram {
    display: grid;
    grid-template-columns: auto minmax(180px, 1fr) auto;
    align-items: center;
    gap: var(--space-4);
    padding: 20px 22px;
  }

  .topo-node {
    display: inline-flex;
    align-items: center;
    gap: 11px;
    padding: 6px 8px;
    border-radius: var(--radius-lg);
    text-align: left;
    min-width: 0;
    transition: background-color 140ms var(--ease-out-quint);
  }

  .topo-node:hover {
    background: var(--hover);
  }

  .node-icon-ring {
    width: 34px;
    height: 34px;
    border-radius: 10px;
    background: var(--surface-subtle);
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

  .node-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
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
    max-width: 170px;
  }

  .node-sub {
    font-size: var(--text-meta);
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 170px;
  }

  .topo-link-track {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    min-height: 36px;
    min-width: 0;
  }

  .topo-svg {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    pointer-events: none;
  }

  .topo-base-line {
    stroke: var(--line-strong);
    stroke-width: 1.25;
  }

  .topo-base-line.dashed {
    stroke: var(--accent);
    stroke-opacity: 0.55;
    stroke-dasharray: 4 4;
  }

  .topo-flow-pulse {
    stroke: var(--ok);
    stroke-width: 1.5;
    stroke-opacity: 0.55;
    stroke-linecap: round;
    stroke-dasharray: 28 292;
    stroke-dashoffset: 320;
    animation: topo-glide 4.4s linear infinite;
  }

  .topo-event-sweep {
    stroke: var(--ink);
    stroke-width: 1.5;
    stroke-opacity: 0.55;
    stroke-linecap: round;
    stroke-dasharray: 42 290;
    stroke-dashoffset: 332;
    animation: topo-sweep-once 680ms var(--ease-out-quart) backwards;
  }

  @keyframes topo-glide {
    from {
      stroke-dashoffset: 320;
    }
    to {
      stroke-dashoffset: 0;
    }
  }

  @keyframes topo-sweep-once {
    from {
      stroke-dashoffset: 332;
      stroke-opacity: 0.65;
    }
    to {
      stroke-dashoffset: -16;
      stroke-opacity: 0;
    }
  }

  .channel-pill {
    position: relative;
    z-index: 1;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 11px;
    border-radius: 999px;
    background: var(--surface);
    box-shadow: 0 0 0 1px var(--line);
    font-size: var(--text-meta);
    color: var(--ink-2);
    max-width: 100%;
  }

  .channel-pill.danger {
    background: var(--accent-soft);
    box-shadow: 0 0 0 1px var(--accent-line);
    color: var(--accent);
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
    max-width: 140px;
  }

  .topo-paused-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 10px 22px;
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

  /* Approval focus morph card */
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
    color: var(--muted);
    align-self: flex-start;
    transition: color 140ms var(--ease-out-quint);
  }

  .tech-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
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

  /* Lower 2-column minimal workbench */
  .workbench-grid {
    display: grid;
    grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr);
    gap: 28px;
    align-items: start;
  }

  .bench-col {
    display: flex;
    flex-direction: column;
    gap: 10px;
    min-width: 0;
  }

  .col-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    padding: 0 2px;
  }

  .col-title {
    margin: 0;
    font-size: var(--text-section);
    font-weight: var(--weight-title);
    color: var(--ink);
  }

  .col-link {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--muted);
    padding: 3px 6px;
    border-radius: var(--radius-sm);
    transition: color 140ms var(--ease-out-quint), background-color 140ms var(--ease-out-quint);
  }

  .col-link:hover {
    color: var(--ink);
    background: var(--hover);
  }

  .saving-inline {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .hairline-list {
    border-top: 1px solid var(--line);
    border-bottom: 1px solid var(--line);
    display: flex;
    flex-direction: column;
  }

  .empty-copy {
    margin: 0;
    padding: 18px 4px;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .activity-row {
    display: grid;
    grid-template-columns: 58px 8px minmax(0, 1fr) auto;
    align-items: center;
    gap: 10px;
    height: 40px;
    width: 100%;
    padding: 0 6px;
    border-bottom: 1px solid var(--line-soft);
    text-align: left;
    transition: background-color 140ms var(--ease-out-quint);
  }

  .activity-row:last-child {
    border-bottom: 0;
  }

  .activity-row:hover {
    background: var(--hover);
    border-radius: var(--radius-sm);
  }

  .activity-row.row-sse-new {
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

  .act-time {
    font-size: var(--text-meta);
    color: var(--faint);
  }

  .act-title {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
    min-width: 0;
  }

  .act-source {
    font-size: var(--text-meta);
    color: var(--muted);
    max-width: 110px;
  }

  .quick-cap-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    min-height: 40px;
    padding: 6px 4px;
    border-bottom: 1px solid var(--line-soft);
  }

  .quick-cap-row:last-child {
    border-bottom: 0;
  }

  .quick-cap-info {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }

  .quick-cap-name {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
    min-width: 0;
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

  .quick-folders-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    width: 100%;
    min-height: 40px;
    padding: 6px 4px;
    text-align: left;
    color: var(--ink-2);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .quick-folders-row:hover {
    background: var(--hover);
    color: var(--ink);
    border-radius: var(--radius-sm);
  }

  .folders-left {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    flex: none;
  }

  .folders-chips {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
    justify-content: flex-end;
  }

  .col-foot {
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

  @media (max-width: 780px) {
    .topo-diagram {
      grid-template-columns: 1fr;
    }
    .workbench-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
