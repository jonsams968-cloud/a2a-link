<script lang="ts">
  import { onMount } from "svelte";
  import AuditDetailContent from "./AuditDetailContent.svelte";
  import DetailSheet from "./DetailSheet.svelte";
  import Icon from "./Icon.svelte";
  import Tooltip from "./Tooltip.svelte";
  import { formatClockTime, humanizeAuditRow } from "../lib/humanize";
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
  let traceFilter = $state<string | null>(null);
  let search = $state("");
  let selectedSeq = $state<number | null>(null);
  let reloading = $state(false);
  let filterTabsEl = $state<HTMLDivElement | undefined>();
  let pillStyle = $state("opacity: 0;");

  let filtered = $derived.by(() => {
    const q = search.trim().toLowerCase();
    return audit.events.filter((row) => {
      if (traceFilter && row.event.trace_id !== traceFilter) return false;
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

  let selectedRow = $derived<AuditEventRow | null>(
    selectedSeq === null ? null : filtered.find((r) => r.sequence === selectedSeq) ?? null,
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

  const categories: Array<{
    id: "all" | "approval" | "policy" | "pairing" | "control";
    label: () => string;
  }> = [
    { id: "all", label: () => m.auditFilterAll },
    { id: "approval", label: () => m.auditFilterApproval },
    { id: "policy", label: () => m.auditFilterPolicy },
    { id: "pairing", label: () => m.auditFilterPairing },
    { id: "control", label: () => m.auditFilterControl },
  ];

  function updatePill() {
    if (!filterTabsEl) return;
    const activeTab = filterTabsEl.querySelector<HTMLElement>(".ftab.active");
    if (!activeTab || activeTab.offsetWidth === 0) {
      pillStyle = "opacity: 0;";
      return;
    }
    pillStyle = `opacity: 1; width: ${activeTab.offsetWidth}px; transform: translateX(${activeTab.offsetLeft - 2}px);`;
  }

  $effect(() => {
    void filterCategory;
    void locale;
    queueMicrotask(updatePill);
  });

  onMount(() => {
    if (typeof window === "undefined") return;
    const onResize = () => updatePill();
    window.addEventListener("resize", onResize);
    let ro: ResizeObserver | undefined;
    if (typeof ResizeObserver !== "undefined" && filterTabsEl) {
      ro = new ResizeObserver(() => updatePill());
      ro.observe(filterTabsEl);
    }
    return () => {
      window.removeEventListener("resize", onResize);
      ro?.disconnect();
    };
  });
</script>

<div class="canvas-scroll">
  <section class="audit-canvas" aria-label={m.auditHeading}>
    <h1 class="sr-only">{m.auditHeading}</h1>

    <!-- Top Single-Row Control Bar -->
    <div class="audit-toolbar">
      <div class="toolbar-left">
        <Tooltip
          text={audit.verified ? m.tooltipAuditVerified : m.tooltipAuditBroken}
          placement="bottom"
        >
          <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
          <span class={["chain-state", !audit.verified && "broken"]} tabindex="0">
            <span class={["dot", audit.verified ? "dot-ok" : "dot-danger"]}></span>
            <span>{audit.verified ? m.auditVerified : m.auditBroken}</span>
            <span class="meta-sep" aria-hidden="true">·</span>
            <span class="meta-count nums">{audit.total_events} {m.auditTotalUnit}</span>
          </span>
        </Tooltip>

        <button
          type="button"
          class="btn btn-sm btn-secondary"
          disabled={reloading}
          onclick={() => void handleReload()}
        >
          <Icon name="refresh" size={12} />
          <span>{m.auditReverify}</span>
        </button>
      </div>

      <div class="toolbar-right">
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

    <!-- Active multi-hop trace_id correlation pill -->
    {#if traceFilter}
      <div class="trace-banner" data-testid="audit-trace-banner">
        <span class="mono">{m.auditTraceFilterPrefix}: {traceFilter}</span>
        <button
          type="button"
          class="btn btn-sm btn-ghost"
          onclick={() => (traceFilter = null)}
        >
          {m.auditTraceClear}
        </button>
      </div>
    {/if}

    <!-- Full-Width Immersive Event List -->
    <div class="audit-list-card">
      {#if auditRows.length === 0}
        <div class="empty-msg">{m.auditEmpty}</div>
      {:else}
        {#each auditRows as entry (entry.row.sequence)}
          <button
            type="button"
            class={[
              "audit-row",
              entry.row.isNew && "row-sse-new",
              entry.isSelected && entry.h.tone === "danger" && "selected",
              entry.isSelected && entry.h.tone !== "danger" && "selected-neutral",
            ]}
            onclick={() => (selectedSeq = entry.row.sequence)}
          >
            <span class="cell-time mono nums">{formatClockTime(entry.row.event.occurred_at)}</span>
            <span class={["cell-status", entry.h.tone === "danger" && "text-danger"]}>
              <span class={["dot", dotToneClass(entry.h.tone)]}></span>
              <span>{entry.h.outcomeLabel}</span>
            </span>
            <span class="cell-main">
              <span class="cell-event truncate">{entry.h.title}</span>
              <span class="cell-summary truncate">{entry.h.reasonDetail || entry.h.description}</span>
            </span>
            <span class="cell-source truncate">{entry.h.sourceName}</span>
            <span class="cell-arrow" aria-hidden="true">
              <Icon name="arrow-right" size={12} />
            </span>
          </button>
        {/each}
      {/if}
    </div>
  </section>
</div>

<DetailSheet
  open={selectedRow !== null}
  title={m.auditDetailTitle}
  closeLabel={m.sheetClose}
  onClose={() => (selectedSeq = null)}
>
  {#if selectedRow}
    <AuditDetailContent
      row={selectedRow}
      {locale}
      {m}
      onSelectTrace={(tid) => {
        traceFilter = tid;
        selectedSeq = null;
      }}
    />
  {/if}
</DetailSheet>

<style>
  .canvas-scroll {
    height: 100%;
    overflow-y: auto;
    scrollbar-gutter: stable;
  }

  .audit-canvas {
    max-width: 960px;
    margin: 0 auto;
    padding: 28px 28px 40px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .audit-toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
  }

  .toolbar-left,
  .toolbar-right {
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }

  .chain-state {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 4px 10px;
    border-radius: 999px;
    background: var(--surface);
    box-shadow: var(--shadow-card);
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
    cursor: default;
  }

  .chain-state.broken {
    background: var(--accent-soft);
    box-shadow: 0 0 0 1px var(--accent-line);
    color: var(--accent);
  }

  .meta-sep {
    color: var(--faint);
  }

  .meta-count {
    color: var(--muted);
    font-weight: var(--weight-regular);
  }

  .search-wrap {
    display: flex;
    align-items: center;
    gap: 7px;
    height: 28px;
    width: 210px;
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

  .audit-list-card {
    border-radius: 14px;
    background: var(--surface);
    box-shadow: var(--shadow-card);
    overflow: hidden;
    display: flex;
    flex-direction: column;
  }

  .audit-row {
    position: relative;
    display: grid;
    grid-template-columns: 68px 80px minmax(0, 1fr) minmax(84px, 132px) 16px;
    align-items: center;
    gap: 12px;
    min-height: 46px;
    width: 100%;
    padding: 8px 16px;
    border-bottom: 1px solid var(--line-soft);
    text-align: left;
    transition: background-color 140ms var(--ease-out-quint);
  }

  .audit-row:last-child {
    border-bottom: 0;
  }

  .audit-row:hover {
    background: var(--hover);
  }

  .cell-arrow {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--faint);
    opacity: 0;
    transform: translateX(0);
    transition: opacity 140ms var(--ease-out-quint), transform 160ms var(--ease-out-quint),
      color 140ms var(--ease-out-quint);
  }

  .audit-row:hover .cell-arrow,
  .audit-row.selected .cell-arrow,
  .audit-row.selected-neutral .cell-arrow {
    opacity: 1;
    color: var(--muted);
  }

  .audit-row:hover .cell-arrow {
    transform: translateX(2px);
  }

  .audit-row.selected {
    background: var(--selected);
  }

  .audit-row.selected::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--accent);
  }

  .audit-row.selected-neutral {
    background: var(--selected-neutral);
  }

  .audit-row.selected-neutral::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--ink);
  }

  .audit-row.row-sse-new {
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

  .cell-time {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .cell-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
    white-space: nowrap;
  }

  .cell-main {
    display: flex;
    align-items: baseline;
    gap: 10px;
    min-width: 0;
  }

  .cell-event {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
    flex: none;
    max-width: 48%;
  }

  .cell-summary {
    font-size: var(--text-sub);
    color: var(--muted);
    min-width: 0;
    flex: 1;
  }

  .cell-source {
    font-size: var(--text-sub);
    color: var(--muted);
    text-align: right;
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
    text-align: center;
    color: var(--muted);
    font-size: var(--text-sub);
  }

  .trace-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 14px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    font-size: var(--text-sub);
    color: var(--ink);
  }
</style>
