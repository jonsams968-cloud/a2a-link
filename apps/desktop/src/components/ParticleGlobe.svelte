<script lang="ts">
  import { onMount } from "svelte";
  import { renderParticleGlobeFrame } from "../lib/pairingCard";

  interface Props {
    seed?: string;
    size?: number;
    label?: string;
  }

  let { seed = "a2a-link", size = 188, label = "Device trust globe" }: Props = $props();

  let canvasEl = $state<HTMLCanvasElement | undefined>();

  function currentTheme(): "light" | "dark" {
    if (typeof document === "undefined") return "light";
    return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  }

  function prefersReducedMotion(): boolean {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return false;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  onMount(() => {
    const canvas = canvasEl;
    if (!canvas) return;
    let ctx: CanvasRenderingContext2D | null = null;
    try {
      ctx = canvas.getContext("2d");
    } catch {
      ctx = null;
    }
    if (!ctx) return;

    const dpr = Math.min(2, typeof window !== "undefined" ? window.devicePixelRatio || 1 : 1);
    canvas.width = Math.round(size * dpr);
    canvas.height = Math.round(size * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    let rafId: number | null = null;
    let rotation = 0.45;
    let pulse = 0;
    let lastTs = 0;

    const drawStatic = () => {
      renderParticleGlobeFrame(ctx, size, size, {
        seed,
        theme: currentTheme(),
        rotationRad: rotation,
        pulsePhase: pulse,
        pointCount: 320,
      });
    };

    if (prefersReducedMotion()) {
      drawStatic();
      const observer = new MutationObserver(() => drawStatic());
      observer.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ["data-theme"],
      });
      return () => observer.disconnect();
    }

    const tick = (ts: number) => {
      const dt = lastTs === 0 ? 16 : Math.min(50, ts - lastTs);
      lastTs = ts;
      rotation += dt * 0.00028;
      pulse += dt * 0.0022;
      drawStatic();
      rafId = window.requestAnimationFrame(tick);
    };

    rafId = window.requestAnimationFrame(tick);

    return () => {
      if (rafId !== null) window.cancelAnimationFrame(rafId);
    };
  });
</script>

<div class="globe-wrap" style="width: {size}px; height: {size}px;" role="img" aria-label={label}>
  <canvas
    bind:this={canvasEl}
    class="globe-canvas"
    style="width: {size}px; height: {size}px;"
    aria-hidden="true"
  ></canvas>
</div>

<style>
  .globe-wrap {
    position: relative;
    display: grid;
    place-items: center;
    margin: 0 auto;
    user-select: none;
    pointer-events: none;
  }

  .globe-canvas {
    display: block;
  }
</style>
