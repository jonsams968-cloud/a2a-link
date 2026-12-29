<script lang="ts">
  import Icon from "./Icon.svelte";
  import Tooltip from "./Tooltip.svelte";
  import { commandShortcutLabel, type Messages } from "../lib/i18n";
  import type { NavSection, SseConnectionState } from "../types/a2a";

  interface Props {
    section: NavSection;
    nodeLabel: string;
    connected: boolean;
    sseState: SseConnectionState;
    killActive: boolean;
    busyKill: boolean;
    m: Messages;
    onOpenCommand: () => void;
    onRefresh: () => void;
    onToggleKill: () => void;
  }

  let {
    section,
    nodeLabel,
    connected,
    sseState,
    killActive,
    busyKill,
    m,
    onOpenCommand,
    onRefresh,
    onToggleKill,
  }: Props = $props();

  const shortcut = commandShortcutLabel();
  let refreshSpinCount = $state(0);

  let sectionTitle = $derived.by(() => {
    switch (section) {
      case "approvals":
        return m.navApprovals;
      case "audit":
        return m.navAudit;
      case "devices":
        return m.navDevices;
      case "capabilities":
        return m.navCapabilities;
      case "settings":
        return m.navSettings;
    }
  });

  let statusMeta = $derived.by(() => {
    if (killActive) return { label: m.statusPaused, tone: "danger" as const };
    if (!connected) return { label: m.statusOffline, tone: "muted" as const };
    if (sseState === "unauthorized") return { label: m.statusUnauthorized, tone: "danger" as const };
    if (sseState === "reconnecting") return { label: m.statusReconnecting, tone: "warn" as const };
    return { label: m.statusRunning, tone: "ok" as const };
  });

  function handleRefreshClick() {
    refreshSpinCount += 1;
    onRefresh();
  }
</script>

<header class={["topbar", killActive && "paused"]}>
  <div class="bar-left">
    <span class="crumb">
      <span class="crumb-root">{nodeLabel}</span>
      <span class="crumb-sep">/</span>
      <h1 class="crumb-cur">{sectionTitle}</h1>
    </span>

    <Tooltip text={statusMeta.label} placement="bottom">
      <span class="status-dot-wrap" role="img" aria-label={statusMeta.label}>
        <span
          class={[
            "dot",
            statusMeta.tone === "ok" && "dot-ok",
            statusMeta.tone === "danger" && "dot-danger",
            statusMeta.tone === "warn" && "dot-warn",
            statusMeta.tone === "muted" && "dot-muted",
          ]}
        ></span>
      </span>
    </Tooltip>
  </div>

  <div class="bar-right">
    <Tooltip text={m.tooltipSearch} {shortcut} placement="bottom">
      <button type="button" class="search-trigger" onclick={onOpenCommand}>
        <Icon name="search" size={13} />
        <span>{m.searchPlaceholder}</span>
        <kbd>{shortcut}</kbd>
      </button>
    </Tooltip>

    <Tooltip text={m.refreshTitle} placement="bottom">
      <button
        type="button"
        class="icon-action"
        onclick={handleRefreshClick}
        aria-label={m.refreshTitle}
      >
        <span class="refresh-spin" style="transform: rotate({refreshSpinCount * 360}deg);">
          <Icon name="refresh" size={14} />
        </span>
      </button>
    </Tooltip>

    <Tooltip text={killActive ? m.tooltipKillResume : m.tooltipKillEngage} placement="bottom">
      {#if killActive}
        <button
          type="button"
          class="btn btn-sm btn-danger-solid"
          disabled={busyKill || !connected}
          onclick={onToggleKill}
        >
          <Icon name="play" size={12} />
          <span>{m.killSwitchResume}</span>
        </button>
      {:else}
        <button
          type="button"
          class="btn btn-sm btn-danger-outline"
          disabled={busyKill || !connected}
          onclick={onToggleKill}
        >
          <Icon name="pause" size={12} />
          <span>{m.killSwitchEngage}</span>
        </button>
      {/if}
    </Tooltip>
  </div>
</header>

<style>
  .topbar {
    grid-column: 2;
    grid-row: 1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 0 var(--space-4);
    background: var(--bg);
    border-bottom: 1px solid var(--line);
    min-width: 0;
  }

  .topbar.paused {
    background: var(--accent-soft);
    border-bottom-color: var(--accent-line);
  }

  .bar-left,
  .bar-right {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    min-width: 0;
  }

  .crumb {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-body);
    line-height: 1;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .crumb-root {
    color: var(--muted);
  }

  .crumb-sep {
    color: var(--faint);
  }

  .crumb-cur {
    margin: 0;
    color: var(--ink);
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    line-height: 1;
  }

  .status-dot-wrap {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 18px;
    height: 18px;
    border-radius: 50%;
    cursor: default;
  }

  .search-trigger {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    height: 28px;
    min-width: 176px;
    padding: 0 9px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-control);
    color: var(--faint);
    font-size: var(--text-sub);
    white-space: nowrap;
    flex: none;
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint),
      transform 140ms var(--ease-out-quint);
  }

  .search-trigger:hover {
    color: var(--ink-2);
    background: var(--hover);
  }

  .search-trigger:active {
    transform: scale(0.98);
  }

  .search-trigger kbd {
    margin-left: auto;
    white-space: nowrap;
  }

  .icon-action {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint),
      transform 140ms var(--ease-out-quint);
  }

  .icon-action:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .icon-action:active {
    transform: scale(0.94);
  }

  .refresh-spin {
    display: inline-flex;
    transition: transform 260ms var(--ease-out-quart);
  }

  @media (max-width: 1020px) {
    .search-trigger {
      width: auto;
      min-width: 0;
    }
    .search-trigger span {
      display: none;
    }
  }
</style>
