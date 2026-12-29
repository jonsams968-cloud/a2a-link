<script lang="ts">
  import { onDestroy, onMount, type Snippet } from "svelte";
  import { portal } from "../lib/portal";
  import {
    TOOLTIP_OPEN_DELAY_MS,
    allocateTooltipId,
    closeAllTooltips,
    closeTooltip,
    getActiveTooltipId,
    isTooltipGroupWarm,
    openTooltip,
    subscribeTooltipGroup,
    wasLastInputKeyboard,
  } from "../lib/tooltip";

  type Placement = "top" | "bottom" | "left" | "right";

  interface Props {
    text?: string;
    shortcut?: string;
    placement?: Placement;
    block?: boolean;
    shrink?: boolean;
    disabled?: boolean;
    children: Snippet;
  }

  let {
    text = "",
    shortcut,
    placement = "top",
    block = false,
    shrink = false,
    disabled = false,
    children,
  }: Props = $props();

  const tooltipId = allocateTooltipId();

  let anchorEl = $state<HTMLSpanElement | undefined>();
  let bubbleEl = $state<HTMLDivElement | undefined>();
  let open = $state(false);
  let pos = $state<{ top: number; left: number; actualPlacement: Placement }>({
    top: 0,
    left: 0,
    actualPlacement: "top",
  });

  let hoverTimer: number | null = null;
  let unsub: (() => void) | undefined;
  let describedTarget: HTMLElement | null = null;
  let prevDescribedBy: string | null = null;

  let canShow = $derived(Boolean(text) && !disabled);

  function syncAriaDescribedBy(active: boolean) {
    const trigger = (anchorEl?.firstElementChild as HTMLElement | null) ?? null;
    if (active && trigger) {
      if (describedTarget !== trigger) {
        if (describedTarget) {
          if (prevDescribedBy !== null) {
            describedTarget.setAttribute("aria-describedby", prevDescribedBy);
          } else {
            describedTarget.removeAttribute("aria-describedby");
          }
        }
        describedTarget = trigger;
        prevDescribedBy = trigger.getAttribute("aria-describedby");
      }
      trigger.setAttribute("aria-describedby", tooltipId);
    } else if (describedTarget) {
      if (prevDescribedBy !== null) {
        describedTarget.setAttribute("aria-describedby", prevDescribedBy);
      } else {
        describedTarget.removeAttribute("aria-describedby");
      }
      describedTarget = null;
      prevDescribedBy = null;
    }
  }

  function clearHoverTimer() {
    if (hoverTimer !== null) {
      window.clearTimeout(hoverTimer);
      hoverTimer = null;
    }
  }

  function safeMatchesFocusVisible(el: HTMLElement): boolean {
    try {
      return el.matches(":focus-visible");
    } catch {
      return false;
    }
  }

  function computePosition() {
    if (!anchorEl || typeof window === "undefined") return;
    const trigger = (anchorEl.firstElementChild as HTMLElement | null) ?? anchorEl;
    const rect = trigger.getBoundingClientRect();
    const bubbleRect = bubbleEl?.getBoundingClientRect();
    const bw = bubbleRect && bubbleRect.width > 0 ? bubbleRect.width : 140;
    const bh = bubbleRect && bubbleRect.height > 0 ? bubbleRect.height : 28;
    const vw = window.innerWidth || 1240;
    const vh = window.innerHeight || 780;
    const gap = 7;
    const margin = 8;

    let actual: Placement = placement;
    if (actual === "top" && rect.top - bh - gap < margin) actual = "bottom";
    else if (actual === "bottom" && rect.bottom + bh + gap > vh - margin) actual = "top";
    else if (actual === "left" && rect.left - bw - gap < margin) actual = "right";
    else if (actual === "right" && rect.right + bw + gap > vw - margin) actual = "left";

    let top = 0;
    let left = 0;

    if (actual === "top") {
      top = rect.top - bh - gap;
      left = rect.left + rect.width / 2 - bw / 2;
    } else if (actual === "bottom") {
      top = rect.bottom + gap;
      left = rect.left + rect.width / 2 - bw / 2;
    } else if (actual === "left") {
      top = rect.top + rect.height / 2 - bh / 2;
      left = rect.left - bw - gap;
    } else {
      top = rect.top + rect.height / 2 - bh / 2;
      left = rect.right + gap;
    }

    left = Math.max(margin, Math.min(left, vw - bw - margin));
    top = Math.max(margin, Math.min(top, vh - bh - margin));

    pos = { top, left, actualPlacement: actual };
  }

  function showNow() {
    if (!canShow) return;
    clearHoverTimer();
    openTooltip(tooltipId);
    open = true;
    queueMicrotask(computePosition);
  }

  function hideNow() {
    clearHoverTimer();
    if (open) {
      open = false;
      closeTooltip(tooltipId);
    }
  }

  function handleMouseEnter() {
    if (!canShow) return;
    clearHoverTimer();
    if (isTooltipGroupWarm()) {
      showNow();
      return;
    }
    hoverTimer = window.setTimeout(() => {
      hoverTimer = null;
      showNow();
    }, TOOLTIP_OPEN_DELAY_MS);
  }

  function handleMouseLeave() {
    hideNow();
  }

  function handlePointerDown() {
    clearHoverTimer();
    if (open) {
      open = false;
      closeAllTooltips();
    }
  }

  function handleFocusIn(e: FocusEvent) {
    if (!canShow) return;
    const target = e.target as HTMLElement | null;
    if (wasLastInputKeyboard() || (target && safeMatchesFocusVisible(target))) {
      showNow();
    }
  }

  function handleFocusOut() {
    hideNow();
  }

  $effect(() => {
    if (!canShow && open) {
      hideNow();
    }
  });

  $effect(() => {
    syncAriaDescribedBy(open && canShow);
    if (open && bubbleEl) {
      computePosition();
    }
  });

  onMount(() => {
    unsub = subscribeTooltipGroup(() => {
      if (open && getActiveTooltipId() !== tooltipId) {
        clearHoverTimer();
        open = false;
      }
    });
  });

  onDestroy(() => {
    clearHoverTimer();
    unsub?.();
    syncAriaDescribedBy(false);
    if (open) {
      closeTooltip(tooltipId);
    }
  });
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<span
  bind:this={anchorEl}
  class={["tooltip-anchor", block && "block", shrink && "shrink"]}
  onmouseenter={handleMouseEnter}
  onmouseleave={handleMouseLeave}
  onpointerdown={handlePointerDown}
  onfocusin={handleFocusIn}
  onfocusout={handleFocusOut}
>
  {@render children()}
</span>

{#if open && canShow}
  <div
    {@attach portal}
    bind:this={bubbleEl}
    id={tooltipId}
    role="tooltip"
    data-placement={pos.actualPlacement}
    class="tooltip-bubble"
    style="top: {pos.top}px; left: {pos.left}px;"
  >
    <span class="tooltip-text">{text}</span>
    {#if shortcut}
      <kbd class="tooltip-kbd">{shortcut}</kbd>
    {/if}
  </div>
{/if}

<style>
  .tooltip-anchor {
    display: inline-flex;
    align-items: center;
    flex: none;
  }

  .tooltip-anchor.shrink {
    flex: 0 1 auto;
    min-width: 0;
  }

  .tooltip-anchor.block {
    display: flex;
    flex: 1 1 auto;
    width: 100%;
    min-width: 0;
  }

  .tooltip-bubble {
    position: fixed;
    z-index: 90;
    pointer-events: none;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    max-width: 260px;
    padding: 5px 9px;
    border-radius: var(--radius-sm);
    background: var(--tooltip-bg);
    color: var(--tooltip-fg);
    border: 1px solid var(--tooltip-border);
    box-shadow: var(--tooltip-shadow);
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    line-height: 1.35;
    animation: tooltip-enter 150ms var(--ease-out-quint) both;
  }

  .tooltip-bubble[data-placement="top"] {
    --tt-dx: 0px;
    --tt-dy: 3px;
  }
  .tooltip-bubble[data-placement="bottom"] {
    --tt-dx: 0px;
    --tt-dy: -3px;
  }
  .tooltip-bubble[data-placement="left"] {
    --tt-dx: 3px;
    --tt-dy: 0px;
  }
  .tooltip-bubble[data-placement="right"] {
    --tt-dx: -3px;
    --tt-dy: 0px;
  }

  .tooltip-text {
    white-space: normal;
  }

  .tooltip-kbd {
    display: inline-flex;
    align-items: center;
    padding: 1px 4px;
    border-radius: 3px;
    background: var(--tooltip-kbd-bg);
    color: inherit;
    box-shadow: none;
    font-size: var(--text-meta);
    font-weight: 500;
    line-height: 1.2;
    flex: none;
  }

  @keyframes tooltip-enter {
    from {
      opacity: 0;
      transform: translate3d(var(--tt-dx, 0px), var(--tt-dy, 3px), 0) scale(0.96);
    }
    to {
      opacity: 1;
      transform: translate3d(0, 0, 0) scale(1);
    }
  }
</style>
