/**
 * Restrained physical pointer-responsive micro-interactions for A2A-Link Desktop.
 *
 * - Svelte 5 attachments (`{@attach pointerSurface}`, `{@attach magneticPull}`)
 * - Updates `--mx` / `--my` (specular sheen & drafting dot-grid loupe)
 * - Updates `--mag-x` / `--mag-y` (micro-magnetic pull, clamped to ±2.5px)
 * - Throttled via `requestAnimationFrame`
 * - Completely silent under `@media (prefers-reduced-motion: reduce)`
 */

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Svelte 5 attachment: tracks pointer coordinates relative to the element and exposes
 * `--mx` / `--my` CSS custom properties plus `data-pointer-hover="true"`.
 */
export function pointerSurface(node: HTMLElement): () => void {
  let rafId: number | null = null;
  let lastX = 0;
  let lastY = 0;

  function cancelPending() {
    if (rafId !== null) {
      window.cancelAnimationFrame(rafId);
      rafId = null;
    }
  }

  function flush() {
    rafId = null;
    node.style.setProperty("--mx", `${lastX.toFixed(1)}px`);
    node.style.setProperty("--my", `${lastY.toFixed(1)}px`);
  }

  function onPointerMove(e: PointerEvent | MouseEvent) {
    if (prefersReducedMotion()) {
      node.removeAttribute("data-pointer-hover");
      return;
    }
    const rect = node.getBoundingClientRect();
    if (rect.width === 0 || rect.height === 0) return;
    lastX = e.clientX - rect.left;
    lastY = e.clientY - rect.top;
    if (node.getAttribute("data-pointer-hover") !== "true") {
      node.setAttribute("data-pointer-hover", "true");
    }
    if (rafId === null) {
      rafId = window.requestAnimationFrame(flush);
    }
  }

  function onPointerLeave() {
    cancelPending();
    node.removeAttribute("data-pointer-hover");
  }

  node.addEventListener("pointermove", onPointerMove, { passive: true });
  node.addEventListener("pointerleave", onPointerLeave, { passive: true });
  node.addEventListener("pointercancel", onPointerLeave, { passive: true });

  return () => {
    cancelPending();
    node.removeEventListener("pointermove", onPointerMove);
    node.removeEventListener("pointerleave", onPointerLeave);
    node.removeEventListener("pointercancel", onPointerLeave);
    node.removeAttribute("data-pointer-hover");
    node.style.removeProperty("--mx");
    node.style.removeProperty("--my");
  };
}

/**
 * Factory for subtle linear micro-magnetic pull toward the pointer
 * (default ±2.5px) via `--mag-x` / `--mag-y`, returning with spring snap on leave.
 */
export function createMagneticPull(maxPx = 2.5): (node: HTMLElement) => () => void {
  return (node: HTMLElement) => {
    let rafId: number | null = null;
    let targetX = 0;
    let targetY = 0;

    function cancelPending() {
      if (rafId !== null) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
    }

    function flush() {
      rafId = null;
      node.style.setProperty("--mag-x", `${targetX.toFixed(2)}px`);
      node.style.setProperty("--mag-y", `${targetY.toFixed(2)}px`);
    }

    function onPointerMove(e: PointerEvent | MouseEvent) {
      if (prefersReducedMotion()) {
        reset();
        return;
      }
      const rect = node.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) return;
      const relX = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      const relY = ((e.clientY - rect.top) / rect.height) * 2 - 1;
      const clampedX = Math.max(-1, Math.min(1, relX));
      const clampedY = Math.max(-1, Math.min(1, relY));
      targetX = clampedX * maxPx;
      targetY = clampedY * maxPx;
      if (node.getAttribute("data-magnetic-active") !== "true") {
        node.setAttribute("data-magnetic-active", "true");
      }
      if (rafId === null) {
        rafId = window.requestAnimationFrame(flush);
      }
    }

    function reset() {
      cancelPending();
      targetX = 0;
      targetY = 0;
      node.removeAttribute("data-magnetic-active");
      node.style.setProperty("--mag-x", "0px");
      node.style.setProperty("--mag-y", "0px");
    }

    node.addEventListener("pointermove", onPointerMove, { passive: true });
    node.addEventListener("pointerleave", reset, { passive: true });
    node.addEventListener("pointercancel", reset, { passive: true });

    return () => {
      cancelPending();
      node.removeEventListener("pointermove", onPointerMove);
      node.removeEventListener("pointerleave", reset);
      node.removeEventListener("pointercancel", reset);
      node.removeAttribute("data-magnetic-active");
      node.style.removeProperty("--mag-x");
      node.style.removeProperty("--mag-y");
    };
  };
}

/** Default ±2.5px micro-magnetic pull attachment (`{@attach magneticPull}`). */
export const magneticPull = createMagneticPull(2.5);
