<script lang="ts">
  import Icon, { type IconName } from "./Icon.svelte";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, AppMode, AppTheme, NavSection } from "../types/a2a";

  interface Props {
    active: NavSection;
    collapsed: boolean;
    pendingCount: number;
    auditCount: number;
    peerCount: number;
    killActive: boolean;
    mode: AppMode;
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
    mode,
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

<aside class="rail" class:collapsed>
  <div class="rail-top">
    <div class="brand-row">
      {#if !collapsed}
        <div class="brand">
          <span class="brand-mark">
            <Icon name="brand" size={13} />
          </span>
          <div class="brand-text">
            <span class="brand-name ts-title">A2A-Link</span>
            <span class="brand-sub">{nodeLabel}</span>
          </div>
        </div>
      {/if}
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
        {@const isCurrent = active === item.id}
        {@const isApprovals = item.id === "approvals"}
        <button
          type="button"
          class="nav-item"
          class:active={isCurrent}
          aria-current={isCurrent ? "page" : undefined}
          title={collapsed ? labelFor(item.id) : undefined}
          onclick={() => onSelect(item.id)}
        >
          <Icon name={item.icon} size={15} />
          {#if !collapsed}
            <span class="nav-label">{labelFor(item.id)}</span>
            {#if isApprovals && (pendingCount > 0 || killActive)}
              <em class="count hot nums">{killActive ? "!" : pendingCount}</em>
            {:else if item.id === "audit" && auditCount > 0}
              <em class="count nums">{auditCount}</em>
            {/if}
          {:else if isApprovals && (pendingCount > 0 || killActive)}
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
        {@const isCurrent = active === item.id}
        <button
          type="button"
          class="nav-item"
          class:active={isCurrent}
          aria-current={isCurrent ? "page" : undefined}
          title={collapsed ? labelFor(item.id) : undefined}
          onclick={() => onSelect(item.id)}
        >
          <Icon name={item.icon} size={15} />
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
    {#if !collapsed}
      <div class="foot-mode">
        <span class="dot" class:dot-ok={mode === "live" && !killActive} class:dot-danger={killActive} class:dot-muted={mode === "demo" && !killActive}></span>
        <span class="foot-mode-text">{mode === "live" ? m.appSubtitleLive : m.appSubtitleDemo}</span>
      </div>
    {/if}

    <div class="foot-controls" class:stacked={collapsed}>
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
    padding: 10px 9px;
    min-width: 0;
    overflow: hidden;
  }

  .rail.collapsed {
    padding: 10px 7px;
  }

  .brand-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 2px 4px 12px;
  }

  .rail.collapsed .brand-row {
    justify-content: center;
    padding: 2px 0 12px;
  }

  .brand {
    display: flex;
    align-items: center;
    gap: 9px;
    min-width: 0;
  }

  .brand-mark {
    width: 24px;
    height: 24px;
    border-radius: 6px;
    background: var(--ink);
    color: var(--bg);
    display: grid;
    place-items: center;
    flex: none;
  }

  .brand-text {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }

  .brand-name {
    font-size: 13px;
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
    transition: background-color 140ms var(--ease-out), color 140ms var(--ease-out);
  }
  .rail-icon-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .nav-group {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .group-label {
    font-size: 11px;
    font-weight: 500;
    color: var(--faint);
    padding: 4px 8px 4px;
  }

  .group-gap {
    padding-top: 16px;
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
    gap: 9px;
    height: 31px;
    padding: 0 8px;
    border-radius: var(--radius-md);
    color: var(--ink-2);
    font-size: 13px;
    font-weight: 470;
    text-align: left;
    transition: background-color 130ms var(--ease-out), color 130ms var(--ease-out);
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
    top: 6px;
    right: 8px;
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

  .foot-mode {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 0 8px;
    font-size: 11.5px;
    color: var(--muted);
  }

  .foot-mode-text {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .foot-controls {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 4px;
  }

  .foot-controls.stacked {
    grid-template-columns: 1fr;
  }

  .foot-btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    height: 28px;
    border-radius: var(--radius-md);
    font-size: 12px;
    color: var(--muted);
    transition: background-color 130ms var(--ease-out), color 130ms var(--ease-out);
  }

  .foot-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }
</style>
