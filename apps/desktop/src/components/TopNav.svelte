<script lang="ts">
  import { onMount } from "svelte";
  import logoUrl from "../assets/logo.png";
  import Icon from "./Icon.svelte";
  import Tooltip from "./Tooltip.svelte";
  import { formatRelayHost, inferRelayMode } from "../lib/humanize";
  import { commandShortcutLabel, type Messages } from "../lib/i18n";
  import type { NavSection, SseConnectionState, StartupMode } from "../types/a2a";

  interface Props {
    active: NavSection;
    nodeLabel: string;
    connected: boolean;
    sseState: SseConnectionState;
    killActive: boolean;
    busyKill: boolean;
    pendingCount: number;
    settingsOpen: boolean;
    relayUrl?: string;
    managedRelayRunning?: boolean;
    configuredRelayMode?: StartupMode;
    m: Messages;
    onSelect: (section: NavSection) => void;
    onOpenCommand: () => void;
    onRefresh: () => void;
    onOpenSettings: () => void;
    onToggleKill: () => void;
  }

  let {
    active,
    nodeLabel,
    connected,
    sseState,
    killActive,
    busyKill,
    pendingCount,
    settingsOpen,
    relayUrl,
    managedRelayRunning = false,
    configuredRelayMode,
    m,
    onSelect,
    onOpenCommand,
    onRefresh,
    onOpenSettings,
    onToggleKill,
  }: Props = $props();

  const shortcut = commandShortcutLabel();
  let refreshSpinCount = $state(0);
  let navEl = $state<HTMLElement | undefined>();
  let pillStyle = $state("opacity: 0;");
  let hoverPillStyle = $state("opacity: 0;");
  let hoveredNavId = $state<NavSection | null>(null);

  const navItems: Array<{ id: NavSection; keyHint: string }> = [
    { id: "overview", keyHint: "1" },
    { id: "access", keyHint: "2" },
    { id: "audit", keyHint: "3" },
  ];

  let relayMode = $derived(inferRelayMode(relayUrl, managedRelayRunning, configuredRelayMode));

  let statusMeta = $derived.by(() => {
    if (killActive) return { label: m.statusPaused, tone: "danger" as const, breathing: false };
    if (!connected) return { label: m.statusOffline, tone: "muted" as const, breathing: false };
    if (sseState === "unauthorized") {
      return { label: m.statusUnauthorized, tone: "danger" as const, breathing: false };
    }
    if (sseState === "reconnecting") {
      return { label: m.statusReconnecting, tone: "warn" as const, breathing: true };
    }
    return { label: m.statusOnline, tone: "ok" as const, breathing: true };
  });

  let identityTooltip = $derived.by(() => {
    const modeLabel = relayMode === "local_quickstart" ? m.relayLabelLocal : m.relayLabelCross;
    const host = formatRelayHost(relayUrl);
    return host && host !== "-" ? `${modeLabel} · ${host}` : modeLabel;
  });

  function labelFor(id: NavSection): string {
    if (id === "overview") return m.navOverview;
    if (id === "access") return m.navAccess;
    return m.navAudit;
  }

  function updatePill() {
    if (!navEl) return;
    const activeBtn = navEl.querySelector<HTMLElement>(".seg-btn.active");
    if (!activeBtn || activeBtn.offsetWidth === 0) {
      pillStyle = "opacity: 0;";
      return;
    }
    pillStyle = `opacity: 1; width: ${activeBtn.offsetWidth}px; transform: translateX(${activeBtn.offsetLeft - 3}px);`;
  }

  function updateHoverPill(targetId: NavSection | null) {
    hoveredNavId = targetId;
    if (!navEl || !targetId || targetId === active) {
      hoverPillStyle = "opacity: 0;";
      return;
    }
    const targetBtn = navEl.querySelector<HTMLElement>(`.seg-btn[data-nav="${targetId}"]`);
    if (!targetBtn || targetBtn.offsetWidth === 0) {
      hoverPillStyle = "opacity: 0;";
      return;
    }
    hoverPillStyle = `opacity: 1; width: ${targetBtn.offsetWidth}px; transform: translateX(${targetBtn.offsetLeft - 3}px);`;
  }

  $effect(() => {
    void active;
    void m;
    void pendingCount;
    void killActive;
    queueMicrotask(() => {
      updatePill();
      if (hoveredNavId === active) {
        hoverPillStyle = "opacity: 0;";
      }
    });
  });

  onMount(() => {
    if (typeof window === "undefined") return;
    const onResize = () => updatePill();
    window.addEventListener("resize", onResize);
    let ro: ResizeObserver | undefined;
    if (typeof ResizeObserver !== "undefined" && navEl) {
      ro = new ResizeObserver(() => updatePill());
      ro.observe(navEl);
    }
    return () => {
      window.removeEventListener("resize", onResize);
      ro?.disconnect();
    };
  });

  function handleRefreshClick() {
    refreshSpinCount += 1;
    onRefresh();
  }
</script>

<header class={["topnav", killActive && "paused"]}>
  <!-- Left: Node identity + restrained breathing status -->
  <div class="nav-left">
    <div class="brand-mark" aria-hidden="true">
      <img src={logoUrl} alt="A2A-Link" class="brand-logo" />
    </div>

    <Tooltip text={identityTooltip} placement="bottom" shrink>
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div class="node-identity" tabindex="0">
        <span class="node-name ts-title">{nodeLabel}</span>
        <span class="identity-sep" aria-hidden="true">·</span>
        <span class={["status-chip", statusMeta.tone]}>
          <span
            class={[
              "dot",
              statusMeta.tone === "ok" && "dot-ok",
              statusMeta.tone === "danger" && "dot-danger",
              statusMeta.tone === "warn" && "dot-warn",
              statusMeta.tone === "muted" && "dot-muted",
              statusMeta.breathing && "dot-breath",
            ]}
          ></span>
          <span>{statusMeta.label}</span>
        </span>
      </div>
    </Tooltip>
  </div>

  <!-- Center: 3-segment floating pill navigation -->
  <nav
    bind:this={navEl}
    class="nav-center"
    aria-label={m.navAriaLabel}
    onmouseleave={() => updateHoverPill(null)}
  >
    <span class="seg-hover-pill" style={hoverPillStyle} aria-hidden="true"></span>
    <span class="seg-pill" style={pillStyle} aria-hidden="true"></span>
    {#each navItems as item}
      <button
        type="button"
        class={["seg-btn", active === item.id && "active"]}
        aria-current={active === item.id ? "page" : undefined}
        data-nav={item.id}
        onmouseenter={() => updateHoverPill(item.id)}
        onclick={() => {
          updateHoverPill(null);
          onSelect(item.id);
        }}
      >
        <span>{labelFor(item.id)}</span>
        {#if item.id === "overview" && (pendingCount > 0 || killActive)}
          <em class="nav-badge nums">{killActive ? "!" : pendingCount}</em>
        {/if}
      </button>
    {/each}
  </nav>

  <!-- Right: Restrained tool cluster -->
  <div class="nav-right">
    <Tooltip text={m.tooltipSearch} {shortcut} placement="bottom">
      <button
        type="button"
        class="cmd-btn"
        aria-label={m.tooltipSearch}
        onclick={onOpenCommand}
      >
        <Icon name="search" size={13} />
        <kbd>{shortcut}</kbd>
      </button>
    </Tooltip>

    <Tooltip text={m.refreshTitle} placement="bottom">
      <button
        type="button"
        class="icon-btn"
        aria-label={m.refreshTitle}
        onclick={handleRefreshClick}
      >
        <span class="refresh-spin" style="transform: rotate({refreshSpinCount * 360}deg);">
          <Icon name="refresh" size={14} />
        </span>
      </button>
    </Tooltip>

    <Tooltip text={m.tooltipSettings} placement="bottom">
      <button
        type="button"
        class={["icon-btn", settingsOpen && "active"]}
        aria-label={m.settingsTitle}
        aria-expanded={settingsOpen}
        onclick={onOpenSettings}
      >
        <Icon name="settings" size={14} />
      </button>
    </Tooltip>

    <Tooltip text={killActive ? m.tooltipKillResume : m.tooltipKillEngage} placement="bottom">
      {#if killActive}
        <button
          type="button"
          class="btn btn-sm btn-danger-solid kill-btn"
          disabled={busyKill || !connected}
          onclick={onToggleKill}
        >
          <Icon name="play" size={11} />
          <span>{m.killSwitchResume}</span>
        </button>
      {:else}
        <button
          type="button"
          class="btn btn-sm btn-danger-outline kill-btn"
          disabled={busyKill || !connected}
          onclick={onToggleKill}
        >
          <Icon name="pause" size={11} />
          <span>{m.killSwitchEngage}</span>
        </button>
      {/if}
    </Tooltip>
  </div>
</header>

<style>
  .topnav {
    height: 54px;
    flex: none;
    display: grid;
    grid-template-columns: 1fr auto 1fr;
    align-items: center;
    gap: var(--space-3);
    padding: 0 var(--space-5);
    background: var(--nav-bg);
    backdrop-filter: blur(14px) saturate(130%);
    -webkit-backdrop-filter: blur(14px) saturate(130%);
    border-bottom: 1px solid var(--line);
    z-index: 20;
    min-width: 0;
  }

  .topnav.paused {
    background: var(--accent-soft);
    border-bottom-color: var(--accent-line);
  }

  .nav-left {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }

  .brand-mark {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    display: grid;
    place-items: center;
    flex: none;
  }

  .brand-logo {
    width: 19px;
    height: 19px;
    object-fit: contain;
    display: block;
  }

  :global([data-theme="dark"]) .brand-logo {
    filter: invert(1);
  }

  .node-identity {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    min-width: 0;
    padding: 4px 8px 4px 4px;
    border-radius: var(--radius-md);
    cursor: default;
    transition: background-color 140ms var(--ease-out-quint);
  }

  .node-identity:hover {
    background: var(--hover);
  }

  .node-name {
    font-size: var(--text-body);
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    max-width: 160px;
  }

  .identity-sep {
    color: var(--faint);
    font-size: var(--text-sub);
    flex: none;
  }

  .status-chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--muted);
    white-space: nowrap;
    flex: none;
  }

  .status-chip.danger {
    color: var(--accent);
  }

  .status-chip.warn {
    color: var(--warn);
  }

  .dot-breath {
    animation: subtle-breath 3s var(--ease-out-quart) infinite;
  }

  @keyframes subtle-breath {
    0%,
    100% {
      opacity: 1;
      transform: scale(1);
    }
    50% {
      opacity: 0.48;
      transform: scale(0.86);
    }
  }

  /* Center 3-segment floating capsule */
  .nav-center {
    position: relative;
    display: inline-flex;
    align-items: center;
    padding: 3px;
    border-radius: 999px;
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
    justify-self: center;
  }

  .seg-hover-pill {
    position: absolute;
    top: 3px;
    left: 3px;
    height: 28px;
    border-radius: 999px;
    background: color-mix(in oklab, var(--ink) 5.5%, transparent);
    pointer-events: none;
    z-index: 0;
    transition: transform 200ms var(--ease-out-quart), width 200ms var(--ease-out-quart),
      opacity 150ms var(--ease-out-quint);
  }

  .seg-pill {
    position: absolute;
    top: 3px;
    left: 3px;
    height: 28px;
    border-radius: 999px;
    background: var(--surface);
    box-shadow: var(--shadow-active-nav);
    pointer-events: none;
    z-index: 1;
    transition: transform 220ms var(--ease-spring-snappy), width 220ms var(--ease-spring-snappy),
      opacity 140ms var(--ease-out-quint);
  }

  .seg-btn {
    position: relative;
    z-index: 2;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 28px;
    padding: 0 15px;
    border-radius: 999px;
    font-size: var(--text-body);
    font-weight: var(--weight-regular);
    color: var(--muted);
    white-space: nowrap;
    transition: color 140ms var(--ease-out-quint);
  }

  .seg-btn:hover {
    color: var(--ink);
  }

  .seg-btn.active {
    color: var(--ink);
    font-weight: var(--weight-medium);
  }

  .nav-badge {
    font-style: normal;
    min-width: 16px;
    height: 16px;
    padding: 0 5px;
    border-radius: 999px;
    background: var(--accent);
    color: #ffffff;
    font-size: 10.5px;
    font-weight: 600;
    line-height: 16px;
    text-align: center;
  }

  /* Right tool cluster */
  .nav-right {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 6px;
    min-width: 0;
  }

  .cmd-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 28px;
    padding: 0 8px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: var(--shadow-control);
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint),
      transform 140ms var(--ease-out-quint);
  }

  .cmd-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .cmd-btn:active {
    transform: scale(0.96);
  }

  .icon-btn {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint),
      transform 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint);
  }

  .icon-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .icon-btn.active {
    background: var(--surface);
    color: var(--ink);
    box-shadow: var(--shadow-active-nav);
  }

  .icon-btn:active {
    transform: scale(0.94);
  }

  .refresh-spin {
    display: inline-flex;
    transition: transform 280ms var(--ease-out-quart);
  }

  .kill-btn {
    margin-left: 2px;
  }
</style>
