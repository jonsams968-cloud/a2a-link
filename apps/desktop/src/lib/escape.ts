/**
 * Deterministic top-most Escape key dispatcher for stacked overlays.
 *
 * Priorities mirror visual z-index layers:
 * - CommandPalette: 65
 * - PairingModal:   60
 * - DetailSheet:    55
 *
 * Pressing Escape closes ONLY the highest-priority open layer (or most recently
 * opened when priorities tie), never leaking through to underlying drawers.
 */

interface EscapeEntry {
  id: number;
  priority: number;
  handler: () => void;
}

let nextId = 0;
const entries: EscapeEntry[] = [];
let attached = false;

function onGlobalKeydown(e: KeyboardEvent) {
  if (e.key !== "Escape" || e.defaultPrevented || entries.length === 0) return;

  let top = entries[0];
  for (let i = 1; i < entries.length; i += 1) {
    const candidate = entries[i];
    if (
      candidate.priority > top.priority ||
      (candidate.priority === top.priority && candidate.id > top.id)
    ) {
      top = candidate;
    }
  }

  e.preventDefault();
  top.handler();
}

function ensureAttached() {
  if (attached || typeof window === "undefined") return;
  attached = true;
  window.addEventListener("keydown", onGlobalKeydown, true);
}

export function registerEscapeHandler(priority: number, handler: () => void): () => void {
  ensureAttached();
  nextId += 1;
  const id = nextId;
  entries.push({ id, priority, handler });

  return () => {
    const idx = entries.findIndex((item) => item.id === id);
    if (idx >= 0) {
      entries.splice(idx, 1);
    }
  };
}
