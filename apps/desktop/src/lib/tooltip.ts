export const TOOLTIP_OPEN_DELAY_MS = 320;
export const TOOLTIP_WARM_GRACE_MS = 250;

type Listener = () => void;

let activeTooltipId: string | null = null;
let warmUntilMs = 0;
let lastInputKeyboard = false;
let globalListenersAttached = false;
let nextTooltipSeq = 0;
const listeners = new Set<Listener>();

function ensureGlobalListeners() {
  if (globalListenersAttached || typeof window === "undefined") return;
  globalListenersAttached = true;

  window.addEventListener(
    "keydown",
    (e: KeyboardEvent) => {
      if (e.key === "Escape" && activeTooltipId !== null) {
        closeAllTooltips();
        return;
      }
      if (
        e.key === "Tab" ||
        e.key === "ArrowUp" ||
        e.key === "ArrowDown" ||
        e.key === "ArrowLeft" ||
        e.key === "ArrowRight" ||
        e.key === "Enter" ||
        e.key === " "
      ) {
        lastInputKeyboard = true;
      }
    },
    true,
  );

  window.addEventListener(
    "pointerdown",
    () => {
      lastInputKeyboard = false;
    },
    true,
  );
}

function notifyListeners() {
  for (const fn of listeners) {
    fn();
  }
}

export function allocateTooltipId(): string {
  ensureGlobalListeners();
  nextTooltipSeq += 1;
  return `a2a-tooltip-${nextTooltipSeq}`;
}

export function getActiveTooltipId(): string | null {
  return activeTooltipId;
}

export function isTooltipGroupWarm(now = Date.now()): boolean {
  return activeTooltipId !== null || now <= warmUntilMs;
}

export function openTooltip(id: string): void {
  ensureGlobalListeners();
  activeTooltipId = id;
  warmUntilMs = Date.now() + TOOLTIP_WARM_GRACE_MS;
  notifyListeners();
}

export function closeTooltip(id: string, now = Date.now()): void {
  if (activeTooltipId !== id) return;
  activeTooltipId = null;
  warmUntilMs = now + TOOLTIP_WARM_GRACE_MS;
  notifyListeners();
}

export function closeAllTooltips(): void {
  if (activeTooltipId === null && warmUntilMs === 0) return;
  activeTooltipId = null;
  warmUntilMs = 0;
  notifyListeners();
}

export function wasLastInputKeyboard(): boolean {
  ensureGlobalListeners();
  return lastInputKeyboard;
}

export function subscribeTooltipGroup(fn: Listener): () => void {
  ensureGlobalListeners();
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function resetTooltipGroupForTest(): void {
  activeTooltipId = null;
  warmUntilMs = 0;
  lastInputKeyboard = false;
  notifyListeners();
}
