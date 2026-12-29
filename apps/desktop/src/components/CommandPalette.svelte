<script lang="ts">
  import Icon, { type IconName } from "./Icon.svelte";
  import type { Messages } from "../lib/i18n";
  import type { NavSection } from "../types/a2a";

  interface Props {
    open: boolean;
    killActive: boolean;
    m: Messages;
    onClose: () => void;
    onNavigate: (section: NavSection) => void;
    onOpenPair: () => void;
    onToggleKill: () => void;
    onProbeLocal: () => void;
    onToggleTheme: () => void;
    onToggleLocale: () => void;
  }

  let {
    open,
    killActive,
    m,
    onClose,
    onNavigate,
    onOpenPair,
    onToggleKill,
    onProbeLocal,
    onToggleTheme,
    onToggleLocale,
  }: Props = $props();

  let query = $state("");
  let selectedIdx = $state(0);
  let inputEl: HTMLInputElement | undefined = $state();

  interface ActionItem {
    id: string;
    label: string;
    icon: IconName;
    run: () => void;
  }

  let allActions = $derived.by<ActionItem[]>(() => {
    const items: ActionItem[] = [
      { id: "nav-approvals", label: m.cmdNavApprovals, icon: "approvals", run: () => onNavigate("approvals") },
      { id: "nav-audit", label: m.cmdNavAudit, icon: "audit", run: () => onNavigate("audit") },
      { id: "nav-devices", label: m.cmdNavDevices, icon: "devices", run: () => onNavigate("devices") },
      { id: "pair", label: m.cmdPairDevice, icon: "plus", run: onOpenPair },
      { id: "nav-cap", label: m.cmdNavCapabilities, icon: "capabilities", run: () => onNavigate("capabilities") },
      { id: "nav-settings", label: m.cmdNavSettings, icon: "settings", run: () => onNavigate("settings") },
      {
        id: "kill",
        label: killActive ? m.killSwitchResume : m.killSwitchEngage,
        icon: killActive ? "play" : "pause",
        run: onToggleKill,
      },
      { id: "probe", label: m.cmdProbeNode, icon: "refresh", run: onProbeLocal },
      { id: "theme", label: m.cmdToggleTheme, icon: "sun", run: onToggleTheme },
      { id: "locale", label: m.cmdToggleLocale, icon: "globe", run: onToggleLocale },
    ];
    return items;
  });

  let filtered = $derived.by(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allActions;
    return allActions.filter((a) => a.label.toLowerCase().includes(q));
  });

  $effect(() => {
    if (open) {
      query = "";
      selectedIdx = 0;
      queueMicrotask(() => inputEl?.focus());
    }
  });

  $effect(() => {
    if (selectedIdx >= filtered.length) {
      selectedIdx = Math.max(0, filtered.length - 1);
    }
  });

  function onKeydown(e: KeyboardEvent) {
    if (!open) return;
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      selectedIdx = filtered.length ? (selectedIdx + 1) % filtered.length : 0;
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      selectedIdx = filtered.length ? (selectedIdx - 1 + filtered.length) % filtered.length : 0;
    } else if (e.key === "Enter" && filtered[selectedIdx]) {
      e.preventDefault();
      filtered[selectedIdx].run();
      onClose();
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

{#if open}
  <div
    class="backdrop"
    role="presentation"
    onclick={(e) => {
      if (e.target === e.currentTarget) onClose();
    }}
  >
    <div
      class="palette"
      role="dialog"
      aria-modal="true"
      aria-label={m.searchPlaceholder}
      tabindex="-1"
    >
      <div class="input-row">
        <Icon name="search" size={14} />
        <input
          bind:this={inputEl}
          bind:value={query}
          placeholder={m.cmdPlaceholder}
          class="palette-input"
        />
        <kbd>ESC</kbd>
      </div>
      <div class="list">
        {#if filtered.length === 0}
          <div class="empty">{m.cmdEmpty}</div>
        {:else}
          {#each filtered as item, idx}
            <button
              type="button"
              class={["row", idx === selectedIdx && "selected"]}
              onmouseenter={() => (selectedIdx = idx)}
              onclick={() => {
                item.run();
                onClose();
              }}
            >
              <Icon name={item.icon} size={14} />
              <span>{item.label}</span>
            </button>
          {/each}
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    display: flex;
    align-items: flex-start;
    justify-content: center;
    padding: 13vh var(--space-4) 0;
    background: rgba(15, 18, 24, 0.36);
    backdrop-filter: blur(8px);
    animation: backdrop-fade 160ms var(--ease-out-quart) both;
  }

  .palette {
    width: 100%;
    max-width: 460px;
    border-radius: var(--radius-lg);
    background: var(--surface);
    box-shadow: var(--shadow-modal);
    overflow: hidden;
    animation: palette-enter 220ms var(--ease-out-quart) both;
  }

  .input-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px var(--space-3);
    border-bottom: 1px solid var(--line);
    color: var(--muted);
    transition: border-color 140ms var(--ease-out-quint), box-shadow 140ms var(--ease-out-quint),
      color 140ms var(--ease-out-quint);
  }

  .input-row:focus-within {
    border-bottom-color: var(--focus-border);
    box-shadow: inset 0 -1px 0 var(--focus-border);
    color: var(--ink-2);
  }

  .palette-input {
    flex: 1;
    border: 0;
    background: transparent;
    color: var(--ink);
    font-size: var(--text-body);
  }

  .palette-input:focus,
  .palette-input:focus-visible {
    outline: none;
  }

  .palette-input::placeholder {
    color: var(--faint);
  }

  .list {
    max-height: 290px;
    overflow-y: auto;
    padding: 6px;
    display: flex;
    flex-direction: column;
    gap: 1px;
  }

  .row {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    height: 34px;
    padding: 0 10px;
    border-radius: var(--radius-md);
    color: var(--ink-2);
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    text-align: left;
    transition: background-color 120ms var(--ease-out-quint), color 120ms var(--ease-out-quint);
  }

  .row.selected,
  .row:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .empty {
    padding: var(--space-5);
    text-align: center;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  @keyframes backdrop-fade {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @keyframes palette-enter {
    from {
      opacity: 0;
      transform: translateY(-6px) scale(0.96);
    }
    to {
      opacity: 1;
      transform: translateY(0) scale(1);
    }
  }
</style>
