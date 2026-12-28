<script lang="ts">
  import Icon from "./Icon.svelte";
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
</script>

<header class={["topbar", killActive && "paused"]}>
  <div class="bar-left">
    <span class="crumb">
      <span class="crumb-root">{nodeLabel}</span>
      <span class="crumb-sep">/</span>
      <strong class="crumb-cur">{sectionTitle}</strong>
    </span>
  </div>

  <div class="bar-right">
    <div class="status-readout">
      <span
        class={[
          "dot",
          statusMeta.tone === "ok" && "dot-ok",
          statusMeta.tone === "danger" && "dot-danger",
          statusMeta.tone === "warn" && "dot-warn",
          statusMeta.tone === "muted" && "dot-muted",
        ]}
      ></span>
      <span>{statusMeta.label}</span>
    </div>

    <button type="button" class="search-trigger" onclick={onOpenCommand}>
      <Icon name="search" size={13} />
      <span>{m.searchPlaceholder}</span>
      <kbd>{shortcut}</kbd>
    </button>

    <button
      type="button"
      class="icon-action"
      onclick={onRefresh}
      title={m.refreshTitle}
      aria-label={m.refreshTitle}
    >
      <Icon name="refresh" size={14} />
    </button>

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
  </div>
</header>

<style>
  .topbar {
    grid-column: 2;
    grid-row: 1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 0 18px;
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
    gap: 10px;
    min-width: 0;
  }

  .crumb {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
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
    color: var(--ink);
    font-weight: 560;
  }

  .search-trigger {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    height: 28px;
    min-width: 176px;
    padding: 0 9px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-control);
    color: var(--faint);
    font-size: 12px;
    white-space: nowrap;
    flex: none;
    transition: background-color 130ms var(--ease-out), color 130ms var(--ease-out);
  }

  .search-trigger:hover {
    color: var(--ink-2);
    background: var(--hover);
  }

  .search-trigger kbd {
    margin-left: auto;
    white-space: nowrap;
  }

  .status-readout {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--ink-2);
    white-space: nowrap;
    padding: 0 4px;
  }

  .icon-action {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    color: var(--muted);
    transition: background-color 130ms var(--ease-out), color 130ms var(--ease-out);
  }

  .icon-action:hover {
    background: var(--hover);
    color: var(--ink);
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
