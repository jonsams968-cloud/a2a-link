<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import type { Messages } from "../lib/i18n";
  import type { ComputeJobSummary } from "../types/a2a";

  interface Props {
    job: ComputeJobSummary;
    m: Messages;
  }

  let { job, m }: Props = $props();

  let showParams = $state(false);

  $effect(() => {
    void job.id;
    showParams = false;
  });

  function formatQuota(timeout: number, bytes: number): string {
    const sec = timeout >= 1000 && timeout % 1000 === 0 ? `${timeout / 1000} s` : `${timeout} ms`;
    const size = bytes >= 1024 && bytes % 1024 === 0 ? `${bytes / 1024} KiB` : `${bytes} B`;
    return `${sec} · ${size}`;
  }
</script>

<div class="sheet-stack">
  <h3 class="ts-title sheet-main-name mono">{job.id}</h3>
  {#if job.description}
    <p class="sheet-desc">{job.description}</p>
  {/if}

  <dl class="facts-grid">
    <dt>{m.fieldTarget}</dt>
    <dd>{job.device_label || job.device}</dd>
    <dt>{m.capQuotaSummary}</dt>
    <dd class="mono nums">{formatQuota(job.timeout_ms, job.max_output_bytes)}</dd>
    <dt>{m.capComputeStatusLabel}</dt>
    <dd>{job.ready ? m.capWorkerReady : m.capWorkerMissing}</dd>
  </dl>

  <div class="tech-wrap">
    <button
      type="button"
      class="tech-toggle"
      aria-expanded={showParams}
      onclick={() => (showParams = !showParams)}
    >
      <span>{m.capParamWhitelist}</span>
      <span class={["chev", showParams && "open"]}>
        <Icon name="chevron" size={13} />
      </span>
    </button>

    <Collapsible open={showParams}>
      <pre class="code-block" data-selectable="true">{job.params?.length
        ? job.params
            .map((p) => `${p.name}: ${p.param_type}${p.required ? " (required)" : ""}`)
            .join("\n")
        : "-"}</pre>
    </Collapsible>
  </div>
</div>

<style>
  .sheet-stack {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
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
