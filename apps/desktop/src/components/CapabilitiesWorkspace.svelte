<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import Tooltip from "./Tooltip.svelte";
  import type { Messages } from "../lib/i18n";
  import type {
    AgentsResponse,
    ComputeJobSummary,
    ComputeResponse,
    DiscoveredAgent,
    SurfacesResponse,
  } from "../types/a2a";

  interface Props {
    agents: AgentsResponse;
    surfaces: SurfacesResponse;
    compute: ComputeResponse;
    m: Messages;
    onSaveAgents: (selectedIds: string[], defaultAgent: string, workdir: string) => Promise<void>;
    onSaveSurfaces: (roots: string[], maxOutputBytes?: number, timeoutMs?: number) => Promise<void>;
  }

  let { agents, surfaces, compute, m, onSaveAgents, onSaveSurfaces }: Props = $props();

  type InspectorFocus =
    | { kind: "agents" }
    | { kind: "folders" }
    | { kind: "compute"; jobId: string };

  let focus = $state<InspectorFocus>({ kind: "agents" });
  let selectedIds = $state<string[]>([]);
  let defaultAgent = $state("");
  let workdir = $state("");
  let roots = $state<string[]>([]);
  let newRoot = $state("");
  let maxBytes = $state("262144");
  let timeoutMs = $state("15000");
  let saving = $state<string | null>(null);
  let showComputeParams = $state(false);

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

  let agentsDirty = $derived(workdir !== (agents.allowed_workdir || ""));
  let quotaDirty = $derived(
    maxBytes !== String(surfaces.max_output_bytes ?? 262144) ||
      timeoutMs !== String(surfaces.timeout_ms ?? 15000),
  );

  let focusedJob = $derived.by<ComputeJobSummary | null>(() => {
    if (focus.kind !== "compute") return null;
    const jobId = focus.jobId;
    return compute.jobs.find((j) => j.id === jobId) ?? compute.jobs[0] ?? null;
  });

  let agentRows = $derived(
    agents.agents.map((agent) => {
      const checked = selectedIds.includes(agent.id);
      const unavailable = !agent.installed && agent.readiness === "unavailable";
      const missing = !agent.installed && !unavailable;
      return {
        agent,
        checked,
        unavailable,
        missing,
        toggleDisabled: !agent.installed && !checked,
      };
    }),
  );

  function agentStatusText(agent: DiscoveredAgent): string {
    if (agent.installed) {
      return agent.readiness === "installed_unverified"
        ? m.capAgentUnverified
        : m.capAgentReady;
    }
    return agent.readiness === "unavailable" ? m.capAgentUnavailable : m.capAgentMissing;
  }

  function folderBasename(path: string): string {
    const clean = path.replace(/[\\/]+$/, "");
    const parts = clean.split(/[\\/]/);
    return parts[parts.length - 1] || path;
  }

  let computeRows = $derived(
    compute.jobs.map((job) => ({
      job,
      isSelected: focus.kind === "compute" && focus.jobId === job.id,
      isReadOnly: job.approval_policy === "read_only_controlled",
    })),
  );

  function formatQuota(timeout: number, bytes: number): string {
    const sec = timeout >= 1000 && timeout % 1000 === 0 ? `${timeout / 1000} s` : `${timeout} ms`;
    const size =
      bytes >= 1024 && bytes % 1024 === 0 ? `${bytes / 1024} KiB` : `${bytes} B`;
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
    focus = { kind: "agents" };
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

  async function saveWorkdir() {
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
    focus = { kind: "folders" };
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
    focus = { kind: "folders" };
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
</script>

<div class="workspace-split">
  <section class="workspace-main" aria-label={m.capHeading}>
    <div class="head-bar">
      <span class="head-summary nums">
        {selectedIds.length} {m.capGroupAgents} · {roots.length} {m.capGroupFolders} · {compute.jobs.length} {m.capGroupCompute}
      </span>
      {#if saving}
        <span class="saving-note">{m.capSaving}</span>
      {/if}
    </div>

    <!-- Group 1: Local AI Agents -->
    <div class="cap-group">
      <button
        type="button"
        class={["group-bar", focus.kind === "agents" && "focused"]}
        onclick={() => (focus = { kind: "agents" })}
      >
        <span class="group-name">{m.capGroupAgents}</span>
        <span class="group-policy">{m.capPolicyApproval}</span>
      </button>

      {#if agentRows.length === 0}
        <div class="empty-line">{m.capNoAgents}</div>
      {:else}
        {#each agentRows as entry (entry.agent.id)}
          <div class="cap-row">
            <div class="cap-row-main">
              <div class="cap-row-left">
                <span class="row-title">{entry.agent.display_name || entry.agent.id}</span>
                {#if defaultAgent === entry.agent.id && entry.checked}
                  <span class="subtle-tag">{m.capDefaultTag}</span>
                {/if}
                {#if entry.agent.version}
                  <span class="row-meta mono">v{entry.agent.version}</span>
                {/if}
                {#if !entry.agent.installed}
                  <span class={["status-tag", entry.unavailable && "warn"]}>
                    {agentStatusText(entry.agent)}
                  </span>
                {/if}
              </div>
              {#if entry.unavailable}
                <div class="row-sub-hint">{m.capAgentUnavailableHint}</div>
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
    </div>

    <!-- Group 2: Read-only Shared Folders -->
    <div class="cap-group">
      <button
        type="button"
        class={["group-bar", focus.kind === "folders" && "focused"]}
        onclick={() => (focus = { kind: "folders" })}
      >
        <span class="group-name">{m.capGroupFolders}</span>
        <span class="group-policy ok">{m.capPolicyReadOnly}</span>
      </button>

      <div class="add-row">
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
          <div class="cap-row">
            <div class="cap-row-left">
              {#if roots.length > 1}
                <Tooltip text={m.tooltipFolderAlias} placement="top">
                  <span class="subtle-tag">{folderBasename(root)}</span>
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
    </div>

    <!-- Group 3: Controlled Compute Templates -->
    <div class="cap-group">
      <div class="group-bar static">
        <span class="group-name">{m.capGroupCompute}</span>
        <span class="group-policy">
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
            class={["cap-row", "clickable", entry.isSelected && "selected-neutral"]}
            onclick={() => {
              focus = { kind: "compute", jobId: entry.job.id };
              showComputeParams = false;
            }}
          >
            <div class="cap-row-left">
              <span class="row-title mono">{entry.job.id}</span>
              <span class="row-meta">{entry.job.device_label || entry.job.device}</span>
            </div>
            <span class={["group-policy", entry.isReadOnly && "ok"]}>
              {entry.isReadOnly ? m.capPolicyReadOnly : m.capPolicyApproval}
            </span>
          </button>
        {/each}
      {/if}
    </div>
  </section>

  <!-- Right Policy Inspector -->
  <aside class="workspace-inspector" aria-label="Capability details">
    {#if focus.kind === "agents"}
      <div class="inspector-body">
        <h2 class="ts-title insp-h2">{m.capGroupAgents}</h2>

        <label class="field-group">
          <span>{m.capWorkdirLabel}</span>
          <input
            bind:value={workdir}
            placeholder={m.capWorkdirPlaceholder}
            class="field mono"
          />
        </label>

        {#if agentsDirty}
          <div class="draft-note">{m.capDraftUnsaved}</div>
        {/if}

        <dl class="facts-grid">
          {#each agents.agents as a}
            <dt>{a.display_name || a.id}</dt>
            <dd>
              <span>{agentStatusText(a)}</span>
              {#if a.version}
                <span class="mono row-meta"> · v{a.version}</span>
              {/if}
            </dd>
          {/each}
        </dl>
      </div>

      <div class="inspector-footer">
        <div class="btn-row">
          <button type="button" class="btn btn-secondary" disabled={!agentsDirty} onclick={revertAgents}>
            {m.capResetDraft}
          </button>
          <button
            type="button"
            class="ts-button flex-1"
            disabled={!agentsDirty || saving === "agents"}
            onclick={() => void saveWorkdir()}
          >
            {m.capApplyChanges}
          </button>
        </div>
      </div>
    {:else if focus.kind === "folders"}
      <div class="inspector-body">
        <h2 class="ts-title insp-h2">{m.capGroupFolders}</h2>

        <label class="field-group">
          <span>{m.capMaxBytesLabel}</span>
          <input type="number" bind:value={maxBytes} class="field mono" />
        </label>

        <label class="field-group">
          <span>{m.capTimeoutLabel}</span>
          <input type="number" bind:value={timeoutMs} class="field mono" />
        </label>

        {#if quotaDirty}
          <div class="draft-note">{m.capDraftUnsaved}</div>
        {/if}

        <dl class="facts-grid">
          <dt>Worker</dt>
          <dd>{surfaces.worker_available ? m.capWorkerReady : m.capWorkerMissing}</dd>
        </dl>
      </div>

      <div class="inspector-footer">
        <div class="btn-row">
          <button type="button" class="btn btn-secondary" disabled={!quotaDirty} onclick={revertSurfaces}>
            {m.capResetDraft}
          </button>
          <button
            type="button"
            class="ts-button flex-1"
            disabled={!quotaDirty || saving === "folders"}
            onclick={() => void saveQuota()}
          >
            {m.capApplyChanges}
          </button>
        </div>
      </div>
    {:else if focusedJob}
      <div class="inspector-body">
        <h2 class="ts-title insp-h2 mono">{focusedJob.id}</h2>
        {#if focusedJob.description}
          <p class="insp-desc">{focusedJob.description}</p>
        {/if}

        <dl class="facts-grid">
          <dt>{m.fieldTarget}</dt>
          <dd>{focusedJob.device_label || focusedJob.device}</dd>
          <dt>{m.capQuotaSummary}</dt>
          <dd class="mono nums">{formatQuota(focusedJob.timeout_ms, focusedJob.max_output_bytes)}</dd>
          <dt>{m.colStatus}</dt>
          <dd>{focusedJob.ready ? m.capWorkerReady : m.capWorkerMissing}</dd>
        </dl>

        <div class="param-section">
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
            <pre class="code-block" data-selectable="true">{focusedJob.params?.length
              ? focusedJob.params
                  .map((p) => `${p.name}: ${p.param_type}${p.required ? " (required)" : ""}`)
                  .join("\n")
              : "-"}</pre>
          </Collapsible>
        </div>
      </div>
    {/if}
  </aside>
</div>

<style>
  .head-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: 40px;
    padding: var(--space-2) var(--space-4);
    border-bottom: 1px solid var(--line);
  }

  .head-summary {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--muted);
  }

  .saving-note {
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .cap-group {
    border-bottom: 1px solid var(--line);
    padding-bottom: var(--space-2);
  }

  .group-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    width: 100%;
    padding: var(--space-3) var(--space-4) var(--space-2);
    text-align: left;
  }

  .group-bar.focused .group-name {
    color: var(--ink);
  }

  .group-bar.static {
    cursor: default;
  }

  .group-name {
    font-size: var(--text-sub);
    font-weight: var(--weight-title);
    color: var(--ink-2);
  }

  .group-policy {
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--muted);
  }

  .group-policy.ok {
    color: var(--ok);
  }

  .add-row {
    display: flex;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-4) var(--space-3);
  }

  .cap-row {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    min-height: 38px;
    width: 100%;
    padding: 6px var(--space-4);
    text-align: left;
    transition: background-color 140ms var(--ease-out-quint);
  }

  .cap-row-main {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }

  .row-sub-hint {
    font-size: var(--text-meta);
    color: var(--warn);
    line-height: var(--leading-sub);
  }

  .status-tag {
    font-size: var(--text-meta);
    color: var(--muted);
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    background: var(--rail);
    white-space: nowrap;
  }

  .status-tag.warn {
    color: var(--warn);
    background: var(--warn-soft);
  }

  .multi-folder-hint {
    padding: 2px var(--space-4) var(--space-2);
    font-size: var(--text-meta);
    color: var(--muted);
    line-height: var(--leading-sub);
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

  .cap-row.clickable:hover {
    background: var(--hover);
  }

  .cap-row.selected-neutral {
    background: var(--selected-neutral);
  }
  .cap-row.selected-neutral::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--ink);
  }

  .cap-row-left {
    display: flex;
    align-items: baseline;
    gap: var(--space-2);
    min-width: 0;
  }

  .row-title {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .row-meta {
    font-size: var(--text-meta);
    color: var(--faint);
  }

  .subtle-tag {
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--muted);
    padding: 1px 6px;
    border-radius: var(--radius-sm);
    background: var(--rail);
    cursor: default;
  }

  .row-path {
    font-size: var(--text-sub);
    color: var(--ink);
    min-width: 0;
  }

  .truncate {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .empty-line {
    padding: var(--space-2) var(--space-4) var(--space-3);
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .insp-h2 {
    margin: 0;
    font-size: var(--text-title);
    line-height: var(--leading-title);
  }

  .insp-desc {
    margin: -8px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .field-group {
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .draft-note {
    font-size: var(--text-sub);
    color: var(--warn);
  }

  .param-section {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .btn-row {
    display: flex;
    gap: var(--space-2);
  }

  .flex-1 {
    flex: 1;
  }
</style>
