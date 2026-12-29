<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import Tooltip from "./Tooltip.svelte";
  import {
    formatClockTime,
    formatDateTime,
    formatRelativeTime,
    humanizeAuditRow,
  } from "../lib/humanize";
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
  let showTechDetails = $state(false);
  let reloading = $state(false);
  let filterTabsEl = $state<HTMLDivElement | undefined>();
  let pillStyle = $state("opacity: 0;");

  let filtered = $derived.by(() => {
    const q = search.trim().toLowerCase();
    return audit.events.filter((row) => {
      const h = humanizeAuditRow(row, locale);
      if (filterCategory !== "all" && h.category !== filterCategory) return false;
      if (!q) return true;
      const hay = [
        h.title,
        h.description,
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
        showTechDetails = false;
      }
    } else {
      selectedSeq = null;
      showTechDetails = false;
    }
  });

  let selectedRow = $derived<AuditEventRow | null>(
    filtered.find((r) => r.sequence === selectedSeq) ?? filtered[0] ?? null,
  );

  let selectedHuman = $derived(
    selectedRow ? humanizeAuditRow(selectedRow, locale) : null,
  );

  let auditRows = $derived(
    filtered.map((row) => ({
      row,
      h: humanizeAuditRow(row, locale),
      isSelected: selectedRow?.sequence === row.sequence,
    })),
  );

  function dotToneClass(tone: "ok" | "warn" | "danger" | "neutral"): string {
    if (tone === "ok") return "dot-ok";
    if (tone === "danger") return "dot-danger";
    if (tone === "warn") return "dot-warn";
    return "dot-muted";
  }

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

  $effect(() => {
    void filterCategory;
    void locale;
    queueMicrotask(() => {
      if (!filterTabsEl) return;
      const activeTab = filterTabsEl.querySelector<HTMLElement>(".ftab.active");
      if (!activeTab || activeTab.offsetWidth === 0) {
        pillStyle = "opacity: 0;";
        return;
      }
      pillStyle = `opacity: 1; width: ${activeTab.offsetWidth}px; transform: translateX(${activeTab.offsetLeft - 2}px);`;
    });
  });
</script>

<div class="workspace-split">
  <section class="workspace-main" aria-label={m.auditHeading}>
    <div class="audit-header">
      <div class="audit-title-row">
        <div class="title-left">
          <Tooltip
            text={audit.verified ? m.tooltipAuditVerified : m.tooltipAuditBroken}
            placement="bottom"
          >
            <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
            <span class={["chain-state", !audit.verified && "broken"]} tabindex="0">
              <span class={["dot", audit.verified ? "dot-ok" : "dot-danger"]}></span>
              <span>{audit.verified ? m.auditVerified : m.auditBroken}</span>
            </span>
          </Tooltip>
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

        <div bind:this={filterTabsEl} class="filter-tabs" role="tablist" aria-label="Filter audit">
          <span class="ftab-pill" style={pillStyle} aria-hidden="true"></span>
          {#each categories as cat}
            <button
              type="button"
              role="tab"
              aria-selected={filterCategory === cat.id}
              class={["ftab", filterCategory === cat.id && "active"]}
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
      {#if auditRows.length === 0}
        <div class="empty-msg">{m.auditEmpty}</div>
      {:else}
        {#each auditRows as entry (entry.row.sequence)}
          <button
            type="button"
            class={[
              "table-row",
              "audit-cols",
              entry.row.isNew && "row-sse-new",
              entry.isSelected && entry.h.tone === "danger" && "selected",
              entry.isSelected && entry.h.tone !== "danger" && "selected-neutral",
            ]}
            onclick={() => {
              selectedSeq = entry.row.sequence;
              showTechDetails = false;
            }}
          >
            <span class="cell-muted mono nums">{formatClockTime(entry.row.event.occurred_at)}</span>
            <span class={["cell-status", entry.h.tone === "danger" && "text-danger"]}>
              <span class={["dot", dotToneClass(entry.h.tone)]}></span>
              <span>{entry.h.outcomeLabel}</span>
            </span>
            <span class="cell-event truncate">{entry.h.title}</span>
            <span class="cell-muted truncate">{entry.h.sourceName}</span>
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
          <span
            class={[
              "insp-badge",
              selectedHuman.tone === "ok" && "ok",
              selectedHuman.tone === "danger" && "danger",
              selectedHuman.tone === "warn" && "warn",
            ]}
          >
            <span class={["dot", dotToneClass(selectedHuman.tone)]}></span>
            <span>{selectedHuman.outcomeLabel}</span>
          </span>
          <span class="insp-rel">{formatRelativeTime(selectedRow.event.occurred_at, locale)}</span>
        </div>

        <div class="insp-head">
          <h2 class="ts-title">{selectedHuman.title}</h2>
          <p class="insp-desc">{selectedHuman.description}</p>
        </div>

        {#if selectedHuman.reasonDetail}
          <div class="reason-callout">
            <div class="reason-title">{m.auditFieldReason}</div>
            <p>{selectedHuman.reasonDetail}</p>
          </div>
        {/if}

        <dl class="facts-grid">
          <dt>{m.auditFieldActor}</dt>
          <dd>{selectedHuman.sourceName}</dd>
          <dt>{m.auditFieldResult}</dt>
          <dd class={[selectedHuman.tone === "danger" && "text-danger"]}>
            {selectedHuman.outcomeLabel}
          </dd>
          <dt>{m.auditFieldTime}</dt>
          <dd class="mono nums">{formatDateTime(selectedRow.event.occurred_at, locale)}</dd>
        </dl>

        <div class="tech-wrap">
          <button
            type="button"
            class="tech-toggle"
            aria-expanded={showTechDetails}
            onclick={() => (showTechDetails = !showTechDetails)}
          >
            <span>{m.auditTechDetailsToggle}</span>
            <span class={["chev", showTechDetails && "open"]}>
              <Icon name="chevron" size={13} />
            </span>
          </button>

          <Collapsible open={showTechDetails}>
            <pre class="code-block" data-selectable="true"><span class="dim">sequence:</span>   #{selectedRow.sequence}
<span class="dim">event_name:</span> {selectedRow.event.event_name}
{#if selectedRow.receipt?.error_code}<span class="hl">error_code: {selectedRow.receipt.error_code}</span>
{/if}<span class="dim">actor_org:</span>  {selectedRow.event.actor?.org_id || "-"}
<span class="dim">task_id:</span>    {selectedRow.event.task_id || "-"}
<span class="dim">trace_id:</span>   {selectedRow.event.trace_id || "-"}
<span class="dim">digest:</span>     {selectedRow.event.event_hash || "-"}</pre>
          </Collapsible>
        </div>
      </div>
    {:else}
      <div class="inspector-body empty-insp">{m.selectItemPrompt}</div>
    {/if}
  </aside>
</div>

<style>
  .audit-header {
    padding: var(--space-3) var(--space-4);
    display: flex;
    flex-direction: column;
    gap: 10px;
    border-bottom: 1px solid var(--line);
  }

  .audit-title-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
  }

  .title-left {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    flex-wrap: wrap;
  }

  .chain-state {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
    cursor: default;
  }

  .chain-state.broken {
    color: var(--accent);
  }

  .meta-count {
    font-size: var(--text-sub);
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
    transition: box-shadow 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .search-wrap:focus-within {
    box-shadow: inset 0 0 0 1px var(--focus-border), 0 0 0 3px var(--focus-ring);
    color: var(--ink-2);
  }

  .search-input {
    border: 0;
    background: transparent;
    color: var(--ink);
    font-size: var(--text-sub);
    width: 100%;
  }

  .search-input:focus,
  .search-input:focus-visible {
    outline: none;
  }

  .search-input::placeholder {
    color: var(--faint);
  }

  .filter-tabs {
    position: relative;
    display: inline-flex;
    height: 28px;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .ftab-pill {
    position: absolute;
    top: 2px;
    left: 2px;
    height: 24px;
    border-radius: var(--radius-sm);
    background: var(--surface);
    box-shadow: var(--shadow-active-nav);
    pointer-events: none;
    z-index: 0;
    transition: transform 220ms var(--ease-spring-snappy), width 220ms var(--ease-spring-snappy),
      opacity 140ms var(--ease-out-quint);
  }

  .ftab {
    position: relative;
    z-index: 1;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    color: var(--muted);
    transition: color 140ms var(--ease-out-quint);
  }
  .ftab:hover {
    color: var(--ink);
  }
  .ftab.active {
    color: var(--ink);
    font-weight: var(--weight-medium);
  }

  .table-head {
    display: grid;
    align-items: center;
    gap: 0 var(--space-3);
    height: 30px;
    padding: 0 var(--space-4);
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--faint);
    border-bottom: 1px solid var(--line);
  }

  .audit-cols {
    grid-template-columns: 68px 74px minmax(110px, 1.5fr) minmax(80px, 0.9fr);
  }

  .table-body {
    display: flex;
    flex-direction: column;
  }

  .table-row {
    position: relative;
    display: grid;
    align-items: center;
    gap: 0 var(--space-3);
    height: 38px;
    width: 100%;
    padding: 0 var(--space-4);
    text-align: left;
    font-size: var(--text-body);
    transition: background-color 140ms var(--ease-out-quint);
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

  .table-row.row-sse-new {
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

  .cell-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
    white-space: nowrap;
  }

  .cell-event {
    color: var(--ink);
    font-weight: var(--weight-medium);
    min-width: 0;
  }

  .cell-muted {
    color: var(--muted);
    font-size: var(--text-sub);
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
    padding: var(--space-6) var(--space-4);
    color: var(--muted);
    font-size: var(--text-sub);
  }

  .insp-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .insp-badge {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--rail);
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
  }

  .insp-badge.ok {
    background: var(--ok-soft);
    color: var(--ok);
  }

  .insp-badge.danger {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .insp-badge.warn {
    background: var(--warn-soft);
    color: var(--warn);
  }

  .insp-rel {
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .insp-head h2 {
    margin: 0;
    font-size: var(--text-title);
    line-height: var(--leading-title);
    color: var(--ink);
  }

  .insp-desc {
    margin: 6px 0 0;
    font-size: var(--text-sub);
    color: var(--ink-2);
    line-height: var(--leading-body);
  }

  .reason-callout {
    padding: 10px var(--space-3);
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    box-shadow: inset 2px 0 0 var(--accent);
  }

  .reason-title {
    font-size: var(--text-meta);
    font-weight: 600;
    color: var(--accent);
  }

  .reason-callout p {
    margin: 3px 0 0;
    font-size: var(--text-sub);
    color: var(--ink);
    line-height: var(--leading-sub);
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

  .empty-insp {
    color: var(--muted);
    font-size: var(--text-sub);
    justify-content: center;
    align-items: center;
    text-align: center;
  }
</style>
