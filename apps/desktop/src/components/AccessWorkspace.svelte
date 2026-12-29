<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import DetailSheet from "./DetailSheet.svelte";
  import Icon from "./Icon.svelte";
  import Tooltip from "./Tooltip.svelte";
  import { formatClockTime, formatFutureExpiry, formatPeerDisplayName } from "../lib/humanize";
  import { portal } from "../lib/portal";
  import { encodeQrSvgData } from "../lib/qr";
  import type { Messages } from "../lib/i18n";
  import type {
    AgentsResponse,
    AppLocale,
    ComputeJobSummary,
    ComputeResponse,
    DiscoveredAgent,
    PairingRecord,
    SurfacesResponse,
    TrustedPeer,
  } from "../types/a2a";

  interface Props {
    peers: TrustedPeer[];
    pairings: PairingRecord[];
    agents: AgentsResponse;
    surfaces: SurfacesResponse;
    compute: ComputeResponse;
    pairModalOpen: boolean;
    locale: AppLocale;
    m: Messages;
    onOpenPairModal: () => void;
    onClosePairModal: () => void;
    onRevokePeer: (orgId: string) => Promise<void>;
    onCreatePairing: (
      ttl: string,
      allowLoopback: boolean,
    ) => Promise<{ pairing_id: string; code: string; expires_at: string }>;
    onAcceptPairing: (
      code: string,
      allowLoopback: boolean,
    ) => Promise<{ peer_org_id: string; kind: string; ack_code?: string }>;
    onRevokePairing: (pairingId: string) => Promise<void>;
    onSaveAgents: (selectedIds: string[], defaultAgent: string, workdir: string) => Promise<void>;
    onSaveSurfaces: (roots: string[], maxOutputBytes?: number, timeoutMs?: number) => Promise<void>;
  }

  let {
    peers,
    pairings,
    agents,
    surfaces,
    compute,
    pairModalOpen,
    locale,
    m,
    onOpenPairModal,
    onClosePairModal,
    onRevokePeer,
    onCreatePairing,
    onAcceptPairing,
    onRevokePairing,
    onSaveAgents,
    onSaveSurfaces,
  }: Props = $props();

  type ActiveSheet =
    | { kind: "peer"; orgId: string }
    | { kind: "compute"; jobId: string }
    | null;

  let activeSheet = $state<ActiveSheet>(null);
  let showPeerTech = $state(false);
  let showComputeParams = $state(false);

  // Pairing modal state
  let modalTab = $state<"create" | "accept">("create");
  let ttl = $state("5m");
  let allowLoopback = $state(false);
  let offerResult = $state<{ pairing_id: string; code: string; expires_at: string } | null>(null);
  let acceptInput = $state("");
  let acceptResult = $state<{ peer_org_id: string; kind: string; ack_code?: string } | null>(null);
  let copiedKey = $state<string | null>(null);
  let modalBusy = $state(false);
  let modalError = $state<string | null>(null);

  // Capability drafts
  let selectedIds = $state<string[]>([]);
  let defaultAgent = $state("");
  let workdir = $state("");
  let roots = $state<string[]>([]);
  let newRoot = $state("");
  let maxBytes = $state("262144");
  let timeoutMs = $state("15000");
  let showQuotaAdvanced = $state(false);
  let saving = $state<string | null>(null);

  $effect(() => {
    selectedIds = agents.agents.filter((a) => a.selected).map((a) => a.id);
    defaultAgent = agents.default_agent || "";
    workdir = agents.allowed_workdir || "";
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
    maxBytes !== String(surfaces.max_output_bytes ?? 262144) ||
      timeoutMs !== String(surfaces.timeout_ms ?? 15000),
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

  let activeQrCode = $derived(
    modalTab === "create" ? offerResult?.code : acceptResult?.ack_code,
  );
  let qrData = $derived(activeQrCode ? encodeQrSvgData(activeQrCode) : null);

  let capSeparator = $derived(locale === "en" ? ", " : "、");

  let peerRows = $derived(
    peers.map((peer) => ({
      peer,
      capsText: peerCapabilities(peer).join(capSeparator) || "-",
    })),
  );

  let selectedPeerCapsText = $derived(
    selectedPeer ? peerCapabilities(selectedPeer).join(capSeparator) || "-" : "-",
  );

  let agentRows = $derived(
    agents.agents.map((agent) => {
      const checked = selectedIds.includes(agent.id);
      const unavailable = !agent.installed && agent.readiness === "unavailable";
      return {
        agent,
        checked,
        unavailable,
        toggleDisabled: !agent.installed && !checked,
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

  function formatQuota(timeout: number, bytes: number): string {
    const sec = timeout >= 1000 && timeout % 1000 === 0 ? `${timeout / 1000} s` : `${timeout} ms`;
    const size = bytes >= 1024 && bytes % 1024 === 0 ? `${bytes / 1024} KiB` : `${bytes} B`;
    return `${sec} · ${size}`;
  }

  function revertAgents() {
    selectedIds = agents.agents.filter((a) => a.selected).map((a) => a.id);
    defaultAgent = agents.default_agent || "";
    workdir = agents.allowed_workdir || "";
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

  async function copyText(text: string, key: string) {
    try {
      await navigator.clipboard.writeText(text);
      copiedKey = key;
      window.setTimeout(() => {
        if (copiedKey === key) copiedKey = null;
      }, 1800);
    } catch {
      modalError = m.toastClipboardError;
    }
  }

  async function handleGenerate() {
    modalBusy = true;
    modalError = null;
    try {
      offerResult = await onCreatePairing(ttl, allowLoopback);
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function handleAccept() {
    const trimmed = acceptInput.trim();
    if (!trimmed) return;
    modalBusy = true;
    modalError = null;
    try {
      acceptResult = await onAcceptPairing(trimmed, allowLoopback);
      acceptInput = "";
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function handleRevokeCurrentPeer() {
    if (!selectedPeer) return;
    const targetOrg = selectedPeer.org_id;
    await onRevokePeer(targetOrg);
    activeSheet = null;
  }

  function onWindowKeydown(e: KeyboardEvent) {
    if (pairModalOpen && e.key === "Escape") {
      e.preventDefault();
      onClosePairModal();
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

<div class="canvas-scroll">
  <div class="access-canvas" aria-label={m.accessHeading}>
    <h1 class="sr-only">{m.accessHeading}</h1>

    <!-- Upper Zone: Trusted Devices & Pairing -->
    <section class="zone" aria-label={m.accessDevicesTitle}>
      <div class="zone-head">
        <div>
          <h2 class="ts-title zone-title">{m.accessDevicesTitle}</h2>
          <p class="zone-sub">{m.accessDevicesSubtitle}</p>
        </div>
        <button type="button" class="btn btn-primary" onclick={onOpenPairModal}>
          <Icon name="plus" size={14} />
          <span>{m.devicesPairButton}</span>
        </button>
      </div>

      <div class="panel-card">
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
                showPeerTech = false;
              }}
            >
              <div class="row-primary">
                <span class={["dot", entry.peer.online === true ? "dot-ok" : "dot-muted"]}></span>
                <span class="row-title truncate">{formatPeerDisplayName(entry.peer, locale)}</span>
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
                  <Icon name="chevron" size={12} />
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
      <div class="panel-card">
        <div class="group-head">
          <span class="group-title">{m.capGroupAgents}</span>
          <span class="policy-tag">{m.capPolicyApproval}</span>
        </div>

        {#if agentRows.length === 0}
          <div class="empty-line">{m.capNoAgents}</div>
        {:else}
          {#each agentRows as entry (entry.agent.id)}
            <div class="list-row">
              <div class="agent-info">
                <div class="agent-title-line">
                  <span class="row-title">{entry.agent.display_name || entry.agent.id}</span>
                  {#if defaultAgent === entry.agent.id && entry.checked}
                    <span class="micro-tag">{m.capDefaultTag}</span>
                  {/if}
                  {#if entry.agent.version}
                    <span class="row-meta mono">v{entry.agent.version}</span>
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
      <div class="panel-card">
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
      <div class="panel-card">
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
                showComputeParams = false;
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
                  <Icon name="chevron" size={12} />
                </span>
              </div>
            </button>
          {/each}
        {/if}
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
    <div class="sheet-stack">
      <div class="sheet-status-row">
        <span class={["dot", selectedPeer.online === true ? "dot-ok" : "dot-muted"]}></span>
        <span>
          {selectedPeer.online === true
            ? m.devicesStateOnline
            : selectedPeer.online === false
              ? m.devicesStateOffline
              : m.devicesStateTrusted}
        </span>
      </div>

      <h3 class="ts-title sheet-main-name">{formatPeerDisplayName(selectedPeer, locale)}</h3>

      <dl class="facts-grid">
        <dt>{m.devicesAuthorizedCaps}</dt>
        <dd>{selectedPeerCapsText}</dd>
        <dt>{m.deviceFieldId}</dt>
        <dd class="mono">{selectedPeer.org_id.replace(/^org:/, "")}</dd>
      </dl>

      <div class="tech-wrap">
        <button
          type="button"
          class="tech-toggle"
          aria-expanded={showPeerTech}
          onclick={() => (showPeerTech = !showPeerTech)}
        >
          <span>{m.devicesTechIds}</span>
          <span class={["chev", showPeerTech && "open"]}>
            <Icon name="chevron" size={13} />
          </span>
        </button>

        <Collapsible open={showPeerTech}>
          <pre class="code-block" data-selectable="true">{`org_id:      ${selectedPeer.org_id}
instance_id: ${selectedPeer.instance_id || "-"}
harness_id:  ${selectedPeer.harness_id || "a2a-node"}
org_key_id:  ${selectedPeer.org_key_id || "-"}
fingerprint: ${selectedPeer.key_fingerprint || "-"}`}</pre>
        </Collapsible>
      </div>
    </div>
  {:else if selectedJob}
    <div class="sheet-stack">
      <h3 class="ts-title sheet-main-name mono">{selectedJob.id}</h3>
      {#if selectedJob.description}
        <p class="sheet-desc">{selectedJob.description}</p>
      {/if}

      <dl class="facts-grid">
        <dt>{m.fieldTarget}</dt>
        <dd>{selectedJob.device_label || selectedJob.device}</dd>
        <dt>{m.capQuotaSummary}</dt>
        <dd class="mono nums">{formatQuota(selectedJob.timeout_ms, selectedJob.max_output_bytes)}</dd>
        <dt>{m.capComputeStatusLabel}</dt>
        <dd>{selectedJob.ready ? m.capWorkerReady : m.capWorkerMissing}</dd>
      </dl>

      <div class="tech-wrap">
        <button
          type="button"
          class="tech-toggle"
          aria-expanded={showComputeParams}
          onclick={() => (showComputeParams = !showComputeParams)}
        >
          <span>{m.capParamWhitelist}</span>
          <span class={["chev", showComputeParams && "open"]}>
            <Icon name="chevron" size={13} />
          </span>
        </button>

        <Collapsible open={showComputeParams}>
          <pre class="code-block" data-selectable="true">{selectedJob.params?.length
            ? selectedJob.params
                .map((p) => `${p.name}: ${p.param_type}${p.required ? " (required)" : ""}`)
                .join("\n")
            : "-"}</pre>
        </Collapsible>
      </div>
    </div>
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
{#if pairModalOpen}
  <div
    {@attach portal}
    class="modal-backdrop"
    role="presentation"
    onclick={(e) => {
      if (e.target === e.currentTarget) onClosePairModal();
    }}
  >
    <div
      class="modal-card"
      role="dialog"
      aria-modal="true"
      aria-label={m.pairModalTitle}
      tabindex="-1"
    >
      <div class="modal-head">
        <h2 class="ts-title">{m.pairModalTitle}</h2>
        <button type="button" class="icon-close" aria-label={m.pairClose} onclick={onClosePairModal}>
          <Icon name="x" size={15} />
        </button>
      </div>

      <div class="modal-tabs" role="tablist">
        <span
          class="mtab-pill"
          style="transform: translateX({modalTab === 'accept' ? '100%' : '0%'});"
          aria-hidden="true"
        ></span>
        <button
          type="button"
          role="tab"
          aria-selected={modalTab === "create"}
          class={["mtab", modalTab === "create" && "active"]}
          onclick={() => {
            modalTab = "create";
            modalError = null;
          }}
        >
          {m.pairTabCreate}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={modalTab === "accept"}
          class={["mtab", modalTab === "accept" && "active"]}
          onclick={() => {
            modalTab = "accept";
            modalError = null;
          }}
        >
          {m.pairTabAccept}
        </button>
      </div>

      <div class="modal-body">
        {#if modalTab === "create"}
          <div class="ttl-row">
            <span class="ttl-label">{m.pairTtlLabel}</span>
            <div class="ttl-group">
              {#each ["5m", "15m", "1h", "24h"] as opt}
                <button
                  type="button"
                  class={["ttl-opt", ttl === opt && "active"]}
                  onclick={() => (ttl = opt)}
                >
                  {opt}
                </button>
              {/each}
            </div>
          </div>

          <button
            type="button"
            class="ts-button full-btn"
            disabled={modalBusy}
            onclick={() => void handleGenerate()}
          >
            <Icon name="qr" size={14} />
            <span>{offerResult ? m.pairRegenerateBtn : m.pairGenerateBtn}</span>
          </button>

          {#if offerResult}
            <div class="qr-panel">
              <div class="qr-meta">
                <span class="nums">
                  {m.pairValidUntil} {formatClockTime(offerResult.expires_at)}
                </span>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  onclick={() => void copyText(offerResult!.code, "offer")}
                >
                  <Icon name={copiedKey === "offer" ? "check" : "copy"} size={13} />
                  <span>{copiedKey === "offer" ? m.pairCopied : m.pairCopyCode}</span>
                </button>
              </div>

              {#if qrData}
                <div class="qr-frame">
                  <svg viewBox={qrData.viewBox} class="qr-svg" role="img" aria-label={m.pairModalTitle}>
                    <rect width={qrData.size} height={qrData.size} fill="#ffffff" />
                    <path d={qrData.path} fill="#18191c" />
                  </svg>
                </div>
              {/if}

              <textarea readonly rows="2" value={offerResult.code} class="field mono code-readonly"></textarea>
            </div>
          {/if}
        {:else}
          <label class="field-col">
            <span>{m.pairInputLabel}</span>
            <textarea
              rows="3"
              spellcheck="false"
              bind:value={acceptInput}
              placeholder={m.pairInputPlaceholder}
              class="field mono"
            ></textarea>
          </label>

          <button
            type="button"
            class="ts-button full-btn"
            disabled={modalBusy}
            onclick={() => void handleAccept()}
          >
            {m.pairAcceptBtn}
          </button>

          {#if acceptResult}
            <div class="ack-panel">
              <strong>{m.pairTrustedSuccess}: {acceptResult.peer_org_id}</strong>
              {#if acceptResult.ack_code}
                <p>{m.pairAckHint}</p>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  onclick={() => void copyText(acceptResult!.ack_code!, "ack")}
                >
                  <Icon name={copiedKey === "ack" ? "check" : "copy"} size={13} />
                  <span>{copiedKey === "ack" ? m.pairCopied : m.pairCopyAck}</span>
                </button>
              {/if}
            </div>
          {/if}
        {/if}

        <label class="loopback-opt">
          <input type="checkbox" bind:checked={allowLoopback} />
          <span>{m.pairLoopbackOption}</span>
        </label>

        {#if modalError}
          <div class="modal-err" role="alert">{modalError}</div>
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .canvas-scroll {
    height: 100%;
    overflow-y: auto;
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
    align-items: flex-end;
    justify-content: space-between;
    gap: var(--space-4);
    padding: 0 2px;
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
    color: var(--faint);
    transform: rotate(-90deg);
  }

  .agent-info {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .agent-title-line {
    display: flex;
    align-items: center;
    gap: 7px;
    flex-wrap: wrap;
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

  .sheet-stack {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  .sheet-status-row {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .sheet-main-name {
    margin: 0;
    font-size: var(--text-title);
    color: var(--ink);
  }

  .sheet-desc {
    margin: -8px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .truncate {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* Centered Pairing Modal */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-4);
    background: var(--sheet-backdrop);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    animation: modal-fade 160ms var(--ease-out-quart) backwards;
  }

  .modal-card {
    width: 100%;
    max-width: 424px;
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: var(--shadow-modal);
    overflow: hidden;
    animation: modal-enter 220ms var(--ease-out-quart) backwards;
  }

  @keyframes modal-fade {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @keyframes modal-enter {
    from {
      opacity: 0;
      transform: translateY(-6px) scale(0.96);
    }
    to {
      opacity: 1;
      transform: translateY(0) scale(1);
    }
  }

  .modal-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px 14px 18px;
    border-bottom: 1px solid var(--line);
  }

  .modal-head h2 {
    margin: 0;
    font-size: 14.5px;
  }

  .icon-close {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .icon-close:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .modal-tabs {
    position: relative;
    display: grid;
    grid-template-columns: 1fr 1fr;
    margin: 14px 16px 0;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .mtab-pill {
    position: absolute;
    top: 2px;
    left: 2px;
    width: calc(50% - 2px);
    height: 28px;
    border-radius: var(--radius-sm);
    background: var(--surface);
    box-shadow: var(--shadow-active-nav);
    pointer-events: none;
    transition: transform 220ms var(--ease-spring-snappy);
  }

  .mtab {
    position: relative;
    z-index: 1;
    height: 28px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    color: var(--muted);
    transition: color 140ms var(--ease-out-quint);
  }

  .mtab.active {
    color: var(--ink);
    font-weight: var(--weight-medium);
  }

  .modal-body {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .ttl-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .ttl-label {
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .ttl-group {
    display: flex;
    gap: 4px;
  }

  .ttl-opt {
    padding: 4px 10px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    color: var(--muted);
    background: var(--rail);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .ttl-opt.active {
    background: var(--ink);
    color: var(--surface);
    font-weight: var(--weight-medium);
  }

  .full-btn {
    width: 100%;
  }

  .qr-panel {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .qr-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .qr-frame {
    display: flex;
    justify-content: center;
    padding: 10px;
    border-radius: var(--radius-md);
    background: #ffffff;
  }

  .qr-svg {
    width: 164px;
    height: 164px;
    display: block;
  }

  .code-readonly {
    font-size: var(--text-meta);
    resize: none;
  }

  .ack-panel {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--ok-soft);
    font-size: var(--text-sub);
  }

  .ack-panel p {
    margin: 0;
    color: var(--ink-2);
  }

  .loopback-opt {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .modal-err {
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent-line);
    font-size: var(--text-sub);
  }
</style>
