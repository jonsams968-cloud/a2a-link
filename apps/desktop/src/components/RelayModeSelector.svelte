<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import type { Messages } from "../lib/i18n";
  import type { StartupMode } from "../types/a2a";

  interface Props {
    mode: StartupMode;
    relayUrl: string;
    allowLoopback: boolean;
    activeMode?: StartupMode | null;
    showRecommended?: boolean;
    disabled?: boolean;
    ariaLabel?: string;
    m: Messages;
    onModeChange: (next: StartupMode) => void;
    onRelayUrlChange: (next: string) => void;
    onAllowLoopbackChange: (next: boolean) => void;
  }

  let {
    mode,
    relayUrl,
    allowLoopback,
    activeMode = null,
    showRecommended = false,
    disabled = false,
    ariaLabel,
    m,
    onModeChange,
    onRelayUrlChange,
    onAllowLoopbackChange,
  }: Props = $props();

  let advancedOpen = $state(false);

  $effect(() => {
    if (allowLoopback) {
      advancedOpen = true;
    }
  });
</script>

<div class="relay-selector">
  <div class="mode-cards" role="radiogroup" aria-label={ariaLabel || m.relayModeLocalTitle}>
    <button
      type="button"
      role="radio"
      aria-checked={mode === "local_quickstart"}
      class={["mode-card", mode === "local_quickstart" && "selected"]}
      {disabled}
      onclick={() => onModeChange("local_quickstart")}
    >
      <div class="mode-card-head">
        <strong>{m.relayModeLocalTitle}</strong>
        {#if activeMode === "local_quickstart"}
          <span class="badge active-tag">{m.relayModeActiveBadge}</span>
        {:else if showRecommended}
          <span class="badge rec-tag">{m.relayModeRecommendedBadge}</span>
        {/if}
      </div>
      <p>{m.relayModeLocalDesc}</p>
    </button>

    <button
      type="button"
      role="radio"
      aria-checked={mode === "cross_device"}
      class={["mode-card", mode === "cross_device" && "selected"]}
      {disabled}
      onclick={() => onModeChange("cross_device")}
    >
      <div class="mode-card-head">
        <strong>{m.relayModeCrossTitle}</strong>
        {#if activeMode === "cross_device"}
          <span class="badge active-tag">{m.relayModeActiveBadge}</span>
        {/if}
      </div>
      <p>{m.relayModeCrossDesc}</p>
    </button>
  </div>

  {#if mode === "cross_device"}
    <div class="cross-box">
      <label class="field-col">
        <span>{m.onboardRelayLabel}</span>
        <input
          value={relayUrl}
          oninput={(e) => onRelayUrlChange((e.currentTarget as HTMLInputElement).value)}
          class="field mono"
          placeholder={m.onboardRelayPlaceholder}
          {disabled}
        />
      </label>

      <button
        type="button"
        class="adv-toggle"
        aria-expanded={advancedOpen}
        onclick={() => (advancedOpen = !advancedOpen)}
      >
        <span>{m.relayAdvancedToggle}</span>
        <span class={["chev", advancedOpen && "open"]}>
          <Icon name="chevron" size={12} />
        </span>
      </button>

      <Collapsible open={advancedOpen}>
        <label class="check-row">
          <input
            type="checkbox"
            checked={allowLoopback}
            onchange={(e) =>
              onAllowLoopbackChange((e.currentTarget as HTMLInputElement).checked)}
            {disabled}
          />
          <span>{m.relayLoopbackAllow}</span>
        </label>
      </Collapsible>
    </div>
  {/if}
</div>

<style>
  .relay-selector {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .mode-cards {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .mode-card {
    text-align: left;
    padding: var(--space-3) 14px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line-strong);
    transition: background-color 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint);
  }

  .mode-card:not(:disabled):hover {
    background: var(--hover);
  }

  .mode-card.selected {
    background: var(--selected-neutral);
    box-shadow: inset 0 0 0 1.5px var(--ink);
  }

  .mode-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    font-size: var(--text-body);
    color: var(--ink);
  }

  .badge {
    padding: 2px 7px;
    border-radius: 999px;
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    flex: none;
  }

  .rec-tag,
  .active-tag {
    background: var(--ok-soft);
    color: var(--ok);
  }

  .mode-card p {
    margin: 5px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
    line-height: var(--leading-sub);
  }

  .cross-box {
    padding: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    display: flex;
    flex-direction: column;
    gap: 9px;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .adv-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    align-self: flex-start;
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    line-height: 1;
    color: var(--muted);
    transition: color 140ms var(--ease-out-quint);
  }

  .adv-toggle:hover {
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

  .check-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }
</style>
