<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";
  import { portal } from "../lib/portal";

  interface Props {
    open: boolean;
    title: string;
    subtitle?: string;
    closeLabel: string;
    onClose: () => void;
    headerExtra?: Snippet;
    children: Snippet;
    footer?: Snippet;
  }

  let {
    open,
    title,
    subtitle,
    closeLabel,
    onClose,
    headerExtra,
    children,
    footer,
  }: Props = $props();

  let panelEl = $state<HTMLElement | undefined>();
  let previousFocus: HTMLElement | null = null;

  $effect(() => {
    if (open) {
      previousFocus =
        typeof document !== "undefined" && document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      queueMicrotask(() => {
        panelEl?.focus();
      });
    } else if (previousFocus) {
      const target = previousFocus;
      previousFocus = null;
      if (target.isConnected) {
        queueMicrotask(() => target.focus());
      }
    }
  });

  function onWindowKeydown(e: KeyboardEvent) {
    if (!open || e.defaultPrevented) return;
    if (e.key === "Escape") {
      e.preventDefault();
      onClose();
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

{#if open}
  <div
    {@attach portal}
    class="sheet-backdrop"
    role="presentation"
    onclick={(e) => {
      if (e.target === e.currentTarget) onClose();
    }}
  >
    <div
      bind:this={panelEl}
      class="detail-sheet"
      role="dialog"
      aria-modal="true"
      aria-label={title}
      tabindex="-1"
    >
      <header class="sheet-head">
        <div class="sheet-head-copy">
          <h2 class="ts-title sheet-title">{title}</h2>
          {#if subtitle}
            <p class="sheet-subtitle">{subtitle}</p>
          {/if}
        </div>
        <div class="sheet-head-right">
          {#if headerExtra}
            {@render headerExtra()}
          {/if}
          <button
            type="button"
            class="sheet-close-btn"
            aria-label={closeLabel}
            onclick={onClose}
          >
            <Icon name="x" size={15} />
          </button>
        </div>
      </header>

      <div class="sheet-body">
        {@render children()}
      </div>

      {#if footer}
        <footer class="sheet-footer">
          {@render footer()}
        </footer>
      {/if}
    </div>
  </div>
{/if}

<style>
  .sheet-backdrop {
    position: fixed;
    inset: 0;
    z-index: 55;
    background: var(--sheet-backdrop);
    animation: sheet-backdrop-fade 180ms var(--ease-out-quart) backwards;
  }

  .detail-sheet {
    position: fixed;
    top: 12px;
    right: 12px;
    bottom: 12px;
    width: min(400px, calc(100vw - 24px));
    border-radius: var(--radius-xl);
    background: var(--sheet-bg);
    backdrop-filter: blur(20px) saturate(140%);
    -webkit-backdrop-filter: blur(20px) saturate(140%);
    box-shadow: var(--sheet-shadow);
    display: flex;
    flex-direction: column;
    overflow: hidden;
    color: var(--ink);
    animation: sheet-slide-in 240ms var(--ease-out-quart) backwards;
  }

  .detail-sheet:focus {
    outline: none;
  }

  .sheet-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-3);
    padding: 16px 18px 14px 20px;
    border-bottom: 1px solid var(--line);
    flex: none;
  }

  .sheet-head-copy {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .sheet-title {
    margin: 0;
    font-size: 15px;
    line-height: 1.3;
    color: var(--ink);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .sheet-subtitle {
    margin: 0;
    font-size: var(--text-meta);
    color: var(--muted);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .sheet-head-right {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    flex: none;
  }

  .sheet-close-btn {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint),
      transform 140ms var(--ease-out-quint);
  }

  .sheet-close-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .sheet-close-btn:active {
    transform: scale(0.94);
  }

  .sheet-body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 18px 20px 24px;
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  .sheet-footer {
    flex: none;
    padding: 14px 20px;
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  @keyframes sheet-backdrop-fade {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @keyframes sheet-slide-in {
    from {
      opacity: 0;
      transform: translateX(24px) scale(0.985);
    }
    to {
      opacity: 1;
      transform: translateX(0) scale(1);
    }
  }
</style>
