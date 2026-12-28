<script lang="ts">
  import logoUrl from "../assets/logo.png";
  import Icon, { type IconName } from "./Icon.svelte";
  import { formatRelayHost, inferRelayMode } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, AppTheme, NavSection, SseConnectionState, StartupMode } from "../types/a2a";

  interface Props {
    active: NavSection;
    collapsed: boolean;
    pendingCount: number;
    auditCount: number;
    peerCount: number;
    killActive: boolean;
    connected: boolean;
    sseState: SseConnectionState;
    relayUrl?: string;
    managedRelayRunning?: boolean;
    configuredRelayMode?: StartupMode;
    theme: AppTheme;
    locale: AppLocale;
    nodeLabel: string;
    m: Messages;
    onSelect: (section: NavSection) => void;
    onToggleCollapse: () => void;
    onToggleTheme: () => void;
    onToggleLocale: () => void;
  }

  let {
    active,
    collapsed,
    pendingCount,
    auditCount,
    peerCount,
    killActive,
    connected,
    sseState,
    relayUrl,
    managedRelayRunning = false,
    configuredRelayMode,
    theme,
    locale,
    nodeLabel,
    m,
    onSelect,
    onToggleCollapse,
    onToggleTheme,
    onToggleLocale,
  }: Props = $props();

  const primaryItems: Array<{ id: NavSection; icon: IconName }> = [
    { id: "approvals", icon: "approvals" },
    { id: "audit", icon: "audit" },
  ];

  const nodeItems: Array<{ id: NavSection; icon: IconName }> = [
    { id: "devices", icon: "devices" },
    { id: "capabilities", icon: "capabilities" },
    { id: "settings", icon: "settings" },
  ];

  let relayMode = $derived(inferRelayMode(relayUrl, managedRelayRunning, configuredRelayMode));

  let statusTone = $derived.by(() => {
    if (killActive || sseState === "unauthorized") return "danger" as const;
    if (!connected) return "muted" as const;
    if (sseState === "reconnecting") return "warn" as const;
    return "ok" as const;
  });

  let statusPrimary = $derived.by(() => {
    if (killActive) return m.sidebarRelayPaused;
    if (!connected) return m.sidebarRelayOffline;
    return relayMode === "local_quickstart" ? m.sidebarRelayLocal : m.sidebarRelayCross;
  });

  let statusSecondary = $derived.by(() => {
    const host = formatRelayHost(relayUrl);
    if (host && host !== "-") return host;
    return nodeLabel;
  });

  function labelFor(id: NavSection): string {
    switch (id) {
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
  }
</script>

<aside class={["rail", collapsed && "collapsed"]}>
  <div class="rail-top">
    <div class="brand-row">
      <div class="brand">
        <span class="brand-mark">
          <img src={logoUrl} alt="A2A-Link" class="brand-logo" />
        </span>
        {#if !collapsed}
          <div class="brand-text">
            <span class="brand-name ts-title">A2A-Link</span>
            <span class="brand-sub">{nodeLabel}</span>
          </div>
        {/if}
      </div>

      <button
        type="button"
        class="rail-icon-btn"
        onclick={onToggleCollapse}
        title={collapsed ? "Expand" : "Collapse"}
        aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
      >
        <Icon name="sidebar" size={15} />
      </button>
    </div>

    <nav aria-label={m.navGroupPrimary} class="nav-group">
      {#if !collapsed}
        <div class="group-label">{m.navGroupPrimary}</div>
      {/if}
      {#each primaryItems as item}
        <button
          type="button"
          class={["nav-item", active === item.id && "active"]}
          aria-current={active === item.id ? "page" : undefined}
          title={collapsed ? labelFor(item.id) : undefined}
          onclick={() => onSelect(item.id)}
        >
          <Icon name={item.icon} size={16} />
          {#if !collapsed}
            <span class="nav-label">{labelFor(item.id)}</span>
            {#if item.id === "approvals" && (pendingCount > 0 || killActive)}
              <em class="count hot nums">{killActive ? "!" : pendingCount}</em>
            {:else if item.id === "audit" && auditCount > 0}
              <em class="count nums">{auditCount}</em>
            {/if}
          {:else if item.id === "approvals" && (pendingCount > 0 || killActive)}
            <span class="collapsed-dot" aria-hidden="true"></span>
          {/if}
        </button>
      {/each}

      {#if !collapsed}
        <div class="group-label group-gap">{m.navGroupNode}</div>
      {:else}
        <div class="rail-sep" aria-hidden="true"></div>
      {/if}

      {#each nodeItems as item}
        <button
          type="button"
          class={["nav-item", active === item.id && "active"]}
          aria-current={active === item.id ? "page" : undefined}
          title={collapsed ? labelFor(item.id) : undefined}
          onclick={() => onSelect(item.id)}
        >
          <Icon name={item.icon} size={16} />
          {#if !collapsed}
            <span class="nav-label">{labelFor(item.id)}</span>
            {#if item.id === "devices" && peerCount > 0}
              <em class="count nums">{peerCount}</em>
            {/if}
          {/if}
        </button>
      {/each}
    </nav>
  </div>

  <div class="rail-foot">
    <button
      type="button"
      class={["foot-status-card", collapsed && "compact"]}
      onclick={() => onSelect("settings")}
      title={collapsed ? `${statusPrimary} · ${statusSecondary}` : m.sidebarRelayClickHint}
      aria-label={`${statusPrimary} · ${statusSecondary}`}
    >
      <span
        class={[
          "dot",
          statusTone === "ok" && "dot-ok",
          statusTone === "danger" && "dot-danger",
          statusTone === "warn" && "dot-warn",
          statusTone === "muted" && "dot-muted",
        ]}
      ></span>
      {#if !collapsed}
        <div class="foot-status-copy">
          <span class="foot-status-main">{statusPrimary}</span>
          <span class="foot-status-sub mono">{statusSecondary}</span>
        </div>
        <span class="foot-status-arrow" aria-hidden="true">
          <Icon name="chevron" size={12} />
        </span>
      {/if}
    </button>

    <div class={["foot-controls", collapsed && "stacked"]}>
      <button
        type="button"
        class="foot-btn"
        onclick={onToggleTheme}
        title={theme === "light" ? m.themeDark : m.themeLight}
        aria-label={theme === "light" ? m.themeDark : m.themeLight}
      >
        <Icon name={theme === "light" ? "moon" : "sun"} size={14} />
        {#if !collapsed}
          <span>{theme === "light" ? m.themeDark : m.themeLight}</span>
        {/if}
      </button>

      <button
        type="button"
        class="foot-btn"
        onclick={onToggleLocale}
        title={locale === "zh-CN" ? "Switch to English" : "切换为简体中文"}
        aria-label={locale === "zh-CN" ? "Switch to English" : "切换为简体中文"}
      >
        <Icon name="globe" size={14} />
        {#if !collapsed}
          <span>{m.langSwitchLabel}</span>
        {/if}
      </button>
    </div>
  </div>
</aside>

<style>
  .rail {
    grid-row: 1 / 3;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    background: var(--rail);
    border-right: 1px solid var(--line);
    padding: 12px 10px 10px;
    min-width: 0;
    overflow: hidden;
  }

  .rail.collapsed {
    padding: 12px 8px 10px;
  }

  .brand-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 2px 2px 13px;
    margin-bottom: 10px;
    border-bottom: 1px solid var(--line-soft);
  }

  .rail.collapsed .brand-row {
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 2px 0 12px;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }

  .brand-mark {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: var(--surface);
    box-shadow: 0 0 0 1px var(--line);
    display: grid;
    place-items: center;
    flex: none;
  }

  .brand-logo {
    width: 20px;
    height: 20px;
    object-fit: contain;
    display: block;
  }

  :global([data-theme="dark"]) .brand-logo {
    filter: invert(1);
  }

  .brand-text {
    display: flex;
    flex-direction: column;
    gap: 1px;
    min-width: 0;
  }

  .brand-name {
    font-size: 13.5px;
    line-height: 1.2;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .brand-sub {
    font-size: 11px;
    line-height: 1.25;
    color: var(--muted);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .rail-icon-btn {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    color: var(--muted);
    flex: none;
    transition: background-color 140ms var(--ease-out), color 140ms var(--ease-out);
  }
  .rail-icon-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .nav-group {
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .group-label {
    font-size: 11px;
    font-weight: 520;
    letter-spacing: 0.02em;
    color: var(--faint);
    padding: 4px 10px 4px;
  }

  .group-gap {
    padding-top: 15px;
  }

  .rail-sep {
    height: 1px;
    background: var(--line);
    margin: 8px 6px;
  }

  .nav-item {
    position: relative;
    display: flex;
    align-items: center;
    gap: 10px;
    height: 34px;
    padding: 0 10px;
    border-radius: 8px;
    color: var(--ink-2);
    font-size: 13px;
    font-weight: 470;
    text-align: left;
    transition: background-color 130ms var(--ease-out), color 130ms var(--ease-out),
      box-shadow 130ms var(--ease-out);
  }

  .rail.collapsed .nav-item {
    justify-content: center;
    padding: 0;
  }

  .nav-item:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .nav-item.active {
    background: var(--surface);
    color: var(--ink);
    font-weight: 560;
    box-shadow: var(--shadow-active-nav);
  }

  .nav-item.active::before {
    content: "";
    position: absolute;
    left: 0;
    top: 7px;
    bottom: 7px;
    width: 2.5px;
    border-radius: 0 2px 2px 0;
    background: var(--ink);
  }

  .nav-label {
    flex: 1;
    min-width: 0;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .count {
    font-style: normal;
    font-size: 11px;
    color: var(--faint);
    margin-left: auto;
  }

  .count.hot {
    color: #ffffff;
    background: var(--accent);
    padding: 1px 6px;
    border-radius: 999px;
    font-weight: 600;
    line-height: 1.35;
  }

  .collapsed-dot {
    position: absolute;
    top: 7px;
    right: 9px;
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--accent);
  }

  .rail-foot {
    border-top: 1px solid var(--line);
    padding-top: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .foot-status-card {
    display: flex;
    align-items: center;
    gap: 9px;
    width: 100%;
    padding: 8px 10px;
    border-radius: 8px;
    background: var(--surface);
    box-shadow: 0 0 0 1px var(--line);
    text-align: left;
    transition: background-color 130ms var(--ease-out), box-shadow 130ms var(--ease-out);
  }

  .foot-status-card:hover {
    background: var(--hover);
    box-shadow: 0 0 0 1px var(--line-strong);
  }

  .foot-status-card.compact {
    justify-content: center;
    padding: 0;
    height: 32px;
    width: 34px;
    margin: 0 auto;
  }

  .foot-status-copy {
    display: flex;
    flex-direction: column;
    min-width: 0;
    flex: 1;
    gap: 1px;
  }

  .foot-status-main {
    font-size: 12px;
    font-weight: 540;
    color: var(--ink);
    line-height: 1.25;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .foot-status-sub {
    font-size: 10.5px;
    color: var(--muted);
    line-height: 1.25;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .foot-status-arrow {
    display: inline-flex;
    color: var(--faint);
    transform: rotate(-90deg);
    flex: none;
  }

  .foot-controls {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 4px;
  }

  .foot-controls.stacked {
    grid-template-columns: 1fr;
    justify-items: center;
  }

  .foot-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 29px;
    width: 100%;
    border-radius: var(--radius-md);
    font-size: 12px;
    color: var(--muted);
    transition: background-color 130ms var(--ease-out), color 130ms var(--ease-out);
  }

  .foot-controls.stacked .foot-btn {
    width: 34px;
    height: 30px;
  }

  .foot-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }
</style>
