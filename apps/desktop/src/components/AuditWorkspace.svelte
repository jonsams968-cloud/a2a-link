<script lang="ts">
  import Icon from "./Icon.svelte";
  import { formatClockTime, formatRelativeTime, humanizeAuditRow } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, AuditEventRow, AuditResponse } from "../types/a2a";

  interface Props {
    audit: AuditResponse;
    locale: AppLocale;
    m: Messages;
    onReload: () => Promise<void>;
  }

  let { audit, locale, m, onReload }: Props = $props();

  let filterCategory = $state<"all" | "approval" | "policy" | "pairing" | "control">("all");
  let search = $state("");
  let selectedSeq = $state<number | null>(null);
  let reloading = $state(false);

  let filtered = $derived.by(() => {
    const q = search.trim().toLowerCase();
    return audit.events.filter((row) => {
      const h = humanizeAuditRow(row, locale);
      if (filterCategory !== "all" && h.category !== filterCategory) return false;
      if (!q) return true;
      const hay = [
        h.title,
        h.sourceName,
        h.outcomeLabel,
        h.reasonDetail || "",
        row.event.event_name,
        String(row.sequence),
        row.event.trace_id || "",
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  });

  $effect(() => {
    if (filtered.length > 0) {
      if (!selectedSeq || !filtered.some((r) => r.sequence === selectedSeq)) {
        selectedSeq = filtered[0].sequence;
      }
    } else {
      selectedSeq = null;
    }
  });

  let selectedRow = $derived<AuditEventRow | null>(
    filtered.find((r) => r.sequence === selectedSeq) ?? filtered[0] ?? null,
  );

  let selectedHuman = $derived(
    selectedRow ? humanizeAuditRow(selectedRow, locale) : null,
  );

  async function handleReload() {
    reloading = true;
    try {
      await onReload();
    } finally {
      reloading = false;
    }
  }

  const categories: Array<{ id: "all" | "approval" | "policy" | "pairing" | "control"; label: () => string }> = [
    { id: "all", label: () => m.auditFilterAll },
    { id: "approval", label: () => m.auditFilterApproval },
    { id: "policy", label: () => m.auditFilterPolicy },
    { id: "pairing", label: () => m.auditFilterPairing },
    { id: "control", label: () => m.auditFilterControl },
  ];
</script>

<div class="workspace-split">
  <section class="workspace-main" aria-label={m.auditHeading}>
    <div class="audit-header">
      <div class="audit-title-row">
        <div class="title-left">
          <h1 class="ts-title page-h1">{m.auditHeading}</h1>
          <span class="chain-state" class:broken={!audit.verified}>
            <span class="dot" class:dot-ok={audit.verified} class:dot-danger={!audit.verified}></span>
            <span>{audit.verified ? m.auditVerified : m.auditBroken}</span>
          </span>
          <span class="meta-count nums">{audit.total_events} {m.auditTotalUnit}</span>
        </div>

        <button
          type="button"
          class="btn btn-sm btn-secondary"
          disabled={reloading}
          onclick={() => void handleReload()}
        >
          <Icon name="refresh" size={13} />
          <span>{m.auditReverify}</span>
        </button>
      </div>

      <div class="filter-bar">
        <div class="search-wrap">
          <Icon name="search" size={13} />
          <input
            bind:value={search}
            placeholder={m.auditSearchPlaceholder}
            class="search-input"
          />
        </div>

        <div class="filter-tabs" role="tablist" aria-label="Filter audit">
          {#each categories as cat}
            <button
              type="button"
              role="tab"
              aria-selected={filterCategory === cat.id}
              class="ftab"
              class:active={filterCategory === cat.id}
              onclick={() => (filterCategory = cat.id)}
            >
              {cat.label()}
            </button>
          {/each}
        </div>
      </div>
    </div>

    <div class="table-head audit-cols">
      <span>{m.colTime}</span>
      <span>{m.colStatus}</span>
      <span>{m.colEvent}</span>
      <span>{m.colDevice}</span>
    </div>

    <div class="table-body">
      {#if filtered.length === 0}
        <div class="empty-msg">{m.auditEmpty}</div>
      {:else}
        {#each filtered as row (row.sequence)}
          {@const h = humanizeAuditRow(row, locale)}
          {@const isSelected = selectedRow?.sequence === row.sequence}
          <button
            type="button"
            class="table-row audit-cols"
            class:selected={isSelected && h.tone === "danger"}
            class:selected-neutral={isSelected && h.tone !== "danger"}
            onclick={() => (selectedSeq = row.sequence)}
          >
            <span class="cell-muted mono nums">{formatClockTime(row.event.occurred_at)}</span>
            <span class="cell-status" class:text-danger={h.tone === "danger"}>
              <span
                class="dot"
                class:dot-ok={h.tone === "ok"}
                class:dot-danger={h.tone === "danger"}
                class:dot-warn={h.tone === "warn"}
                class:dot-muted={h.tone === "neutral"}
              ></span>
              <span>{h.outcomeLabel}</span>
            </span>
            <span class="cell-event truncate">{h.title}</span>
            <span class="cell-muted truncate">{h.sourceName}</span>
          </button>
        {/each}
      {/if}
    </div>
  </section>

  <!-- Right Evidence Inspector -->
  <aside class="workspace-inspector" aria-label="Audit details">
    {#if selectedRow && selectedHuman}
      <div class="inspector-body">
        <div class="insp-top">
          <span class="insp-status" class:text-danger={selectedHuman.tone === "danger"}>
            <span
              class="dot"
              class:dot-ok={selectedHuman.tone === "ok"}
              class:dot-danger={selectedHuman.tone === "danger"}
              class:dot-warn={selectedHuman.tone === "warn"}
              class:dot-muted={selectedHuman.tone === "neutral"}
            ></span>
            <span>{selectedHuman.outcomeLabel}</span>
          </span>
          <span class="mono nums seq-tag">#{selectedRow.sequence}</span>
        </div>

        <div class="insp-head">
          <h2 class="ts-title">{selectedHuman.title}</h2>
          <p class="insp-rel">{formatRelativeTime(selectedRow.event.occurred_at, locale)}</p>
        </div>

        {#if selectedHuman.reasonDetail}
          <div class="reason-callout">
            <div class="reason-title">{m.auditFieldReason}</div>
            <p>{selectedHuman.reasonDetail}</p>
          </div>
        {/if}

        <dl class="facts-grid">
          <dt>{m.auditFieldSeq}</dt>
          <dd class="mono nums">#{selectedRow.sequence}</dd>
          <dt>{m.auditFieldTime}</dt>
          <dd class="mono nums">{selectedRow.event.occurred_at}</dd>
          <dt>{m.auditFieldActor}</dt>
          <dd>{selectedHuman.sourceName}</dd>
          <dt>{m.auditFieldResult}</dt>
          <dd>{selectedHuman.outcomeLabel}</dd>
          {#if selectedRow.event.event_hash}
            <dt>{m.auditFieldHash}</dt>
            <dd class="mono truncate" data-selectable="true">{selectedRow.event.event_hash}</dd>
          {/if}
        </dl>

        <div class="raw-section">
          <div class="raw-label">{m.auditRawEnvelope}</div>
          <pre class="code-block" data-selectable="true"><span class="dim">event_name:</span> {selectedRow.event.event_name}
{#if selectedRow.receipt?.error_code}<span class="hl">error_code: {selectedRow.receipt.error_code}</span>{/if}<span class="dim">actor_org:</span>  {selectedRow.event.actor?.org_id || "-"}
<span class="dim">task_id:</span>    {selectedRow.event.task_id || "-"}
<span class="dim">trace_id:</span>   {selectedRow.event.trace_id || "-"}
<span class="dim">digest:</span>     {selectedRow.event.event_hash || "-"}</pre>
        </div>
      </div>
    {:else}
      <div class="inspector-body empty-insp">{m.selectItemPrompt}</div>
    {/if}
  </aside>
</div>

<style>
  .audit-header {
    padding: 18px 18px 12px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    border-bottom: 1px solid var(--line);
  }

  .audit-title-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }

  .title-left {
    display: flex;
    align-items: baseline;
    gap: 12px;
    flex-wrap: wrap;
  }

  .page-h1 {
    margin: 0;
    font-size: 16px;
    color: var(--ink);
  }

  .chain-state {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--ink-2);
  }

  .chain-state.broken {
    color: var(--accent);
    font-weight: 560;
  }

  .meta-count {
    font-size: 12px;
    color: var(--faint);
  }

  .filter-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }

  .search-wrap {
    display: flex;
    align-items: center;
    gap: 7px;
    height: 28px;
    width: 220px;
    padding: 0 9px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line-strong);
    color: var(--faint);
  }

  .search-input {
    border: 0;
    background: transparent;
    color: var(--ink);
    font-size: 12px;
    width: 100%;
  }

  .search-input::placeholder {
    color: var(--faint);
  }

  .filter-tabs {
    display: inline-flex;
    height: 28px;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .ftab {
    padding: 0 10px;
    border-radius: var(--radius-sm);
    font-size: 12px;
    color: var(--muted);
  }
  .ftab:hover {
    color: var(--ink);
  }
  .ftab.active {
    background: var(--surface);
    color: var(--ink);
    font-weight: 540;
    box-shadow: var(--shadow-active-nav);
  }

  .table-head {
    display: grid;
    align-items: center;
    gap: 0 12px;
    height: 30px;
    padding: 0 18px;
    font-size: 11.5px;
    color: var(--faint);
    border-bottom: 1px solid var(--line);
  }

  .audit-cols {
    grid-template-columns: 76px 84px minmax(180px, 1.5fr) minmax(120px, 0.9fr);
  }

  .table-body {
    display: flex;
    flex-direction: column;
  }

  .table-row {
    position: relative;
    display: grid;
    align-items: center;
    gap: 0 12px;
    height: 36px;
    width: 100%;
    padding: 0 18px;
    text-align: left;
    font-size: 13px;
    transition: background-color 110ms var(--ease-out);
  }

  .table-row:hover {
    background: var(--hover);
  }

  .table-row.selected {
    background: var(--selected);
  }
  .table-row.selected::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--accent);
  }

  .table-row.selected-neutral {
    background: var(--selected-neutral);
  }
  .table-row.selected-neutral::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--ink);
  }

  .cell-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .cell-event {
    color: var(--ink);
    font-weight: 470;
    min-width: 0;
  }

  .cell-muted {
    color: var(--muted);
    font-size: 12.5px;
    min-width: 0;
  }

  .truncate {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .text-danger {
    color: var(--accent) !important;
  }

  .empty-msg {
    padding: 28px 18px;
    color: var(--muted);
    font-size: 12.5px;
  }

  .insp-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .insp-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    font-weight: 560;
    color: var(--ink-2);
  }

  .seq-tag {
    font-size: 12px;
    color: var(--faint);
  }

  .insp-head h2 {
    margin: 0;
    font-size: 16px;
    line-height: 1.3;
    color: var(--ink);
  }

  .insp-rel {
    margin: 4px 0 0;
    font-size: 12px;
    color: var(--muted);
  }

  .reason-callout {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    box-shadow: inset 2px 0 0 var(--accent);
  }

  .reason-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--accent);
  }

  .reason-callout p {
    margin: 3px 0 0;
    font-size: 12.5px;
    color: var(--ink);
    line-height: 1.45;
  }

  .raw-section {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }

  .raw-label {
    font-size: 11.5px;
    font-weight: 540;
    color: var(--muted);
  }

  .empty-insp {
    color: var(--muted);
    font-size: 12.5px;
    justify-content: center;
    align-items: center;
    text-align: center;
  }
</style>
