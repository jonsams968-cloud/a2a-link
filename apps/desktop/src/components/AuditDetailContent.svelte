<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import { formatDateTime, formatRelativeTime, humanizeAuditRow } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, AuditEventRow } from "../types/a2a";

  interface Props {
    row: AuditEventRow;
    locale: AppLocale;
    m: Messages;
    onSelectTrace?: (traceId: string) => void;
  }

  let { row, locale, m, onSelectTrace }: Props = $props();

  let showTechDetails = $state(false);

  $effect(() => {
    void row.sequence;
    showTechDetails = false;
  });

  let human = $derived(humanizeAuditRow(row, locale));

  function dotToneClass(tone: "ok" | "warn" | "danger" | "neutral"): string {
    if (tone === "ok") return "dot-ok";
    if (tone === "danger") return "dot-danger";
    if (tone === "warn") return "dot-warn";
    return "dot-muted";
  }
</script>

<div class="audit-detail">
  <div class="detail-top">
    <span
      class={[
        "status-badge",
        human.tone === "ok" && "ok",
        human.tone === "danger" && "danger",
        human.tone === "warn" && "warn",
      ]}
    >
      <span class={["dot", dotToneClass(human.tone)]}></span>
      <span>{human.outcomeLabel}</span>
    </span>
    <span class="detail-rel">{formatRelativeTime(row.event.occurred_at, locale)}</span>
  </div>

  <div class="detail-head">
    <h3 class="ts-title">{human.title}</h3>
    <p class="detail-desc">{human.description}</p>
  </div>

  {#if human.reasonDetail}
    <div class="reason-callout">
      <div class="reason-title">{m.auditFieldReason}</div>
      <p>{human.reasonDetail}</p>
    </div>
  {/if}

  <dl class="facts-grid">
    <dt>{m.auditFieldActor}</dt>
    <dd>{human.sourceName}</dd>
    <dt>{m.auditFieldResult}</dt>
    <dd class={[human.tone === "danger" && "text-danger"]}>{human.outcomeLabel}</dd>
    <dt>{m.auditFieldTime}</dt>
    <dd class="mono nums">{formatDateTime(row.event.occurred_at, locale)}</dd>
  </dl>

  {#if row.event.trace_id && onSelectTrace}
    <button
      type="button"
      class="btn btn-sm btn-secondary"
      data-testid="audit-trace-link-btn"
      onclick={() => onSelectTrace?.(row.event.trace_id!)}
    >
      <span>{m.auditViewTraceBtn}: {row.event.trace_id}</span>
    </button>
  {/if}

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
      <pre class="code-block" data-selectable="true"><span class="dim">sequence:</span>   #{row.sequence}
<span class="dim">event_name:</span> {row.event.event_name}
{#if row.receipt?.error_code}<span class="hl">error_code: {row.receipt.error_code}</span>
{/if}<span class="dim">actor_org:</span>  {row.event.actor?.org_id || "-"}
<span class="dim">task_id:</span>    {row.event.task_id || "-"}
<span class="dim">trace_id:</span>   {row.event.trace_id || "-"}
<span class="dim">digest:</span>     {row.event.event_hash || "-"}</pre>
    </Collapsible>
  </div>
</div>

<style>
  .audit-detail {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  .detail-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .status-badge {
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

  .status-badge.ok {
    background: var(--ok-soft);
    color: var(--ok);
  }

  .status-badge.danger {
    background: var(--accent-soft);
    color: var(--accent);
  }

  .status-badge.warn {
    background: var(--warn-soft);
    color: var(--warn);
  }

  .detail-rel {
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .detail-head h3 {
    margin: 0;
    font-size: var(--text-title);
    line-height: var(--leading-title);
    color: var(--ink);
  }

  .detail-desc {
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

  .text-danger {
    color: var(--accent);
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
</style>
