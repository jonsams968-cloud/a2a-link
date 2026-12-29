<script lang="ts">
  import type { Snippet } from "svelte";

  interface Props {
    open: boolean;
    children: Snippet;
  }

  let { open, children }: Props = $props();

  let mounted = $state(false);
  let expanded = $state(false);
  let closeTimer: number | null = null;
  let rafId: number | null = null;

  function prefersReducedMotion(): boolean {
    return (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  $effect(() => {
    if (closeTimer !== null) {
      window.clearTimeout(closeTimer);
      closeTimer = null;
    }
    if (rafId !== null) {
      window.cancelAnimationFrame(rafId);
      rafId = null;
    }

    if (open) {
      mounted = true;
      if (prefersReducedMotion()) {
        expanded = true;
      } else {
        expanded = false;
        rafId = window.requestAnimationFrame(() => {
          rafId = window.requestAnimationFrame(() => {
            expanded = true;
            rafId = null;
          });
        });
      }
    } else if (mounted) {
      expanded = false;
      if (prefersReducedMotion()) {
        mounted = false;
      } else {
        closeTimer = window.setTimeout(() => {
          mounted = false;
          closeTimer = null;
        }, 220);
      }
    }

    return () => {
      if (closeTimer !== null) window.clearTimeout(closeTimer);
      if (rafId !== null) window.cancelAnimationFrame(rafId);
    };
  });
</script>

{#if mounted}
  <div class={["accordion", expanded && "open"]}>
    <div class="accordion-inner">
      {@render children()}
    </div>
  </div>
{/if}
