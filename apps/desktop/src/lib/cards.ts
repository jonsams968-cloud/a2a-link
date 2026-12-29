import type { IconName } from "../components/Icon.svelte";
import type { Messages } from "./i18n";

export type OverviewCardId =
  | "agents-deck"
  | "activity-pulse"
  | "boundary-bay"
  | "peers-dock"
  | "knock-doorbell"
  | "async-transfers"
  | "node-telemetry";

export type CardSpan = "compact" | "wide";

export interface OverviewCardDefinition {
  id: OverviewCardId;
  icon: IconName;
  defaultVisible: boolean;
  defaultSpan: CardSpan;
  titleKey: keyof Messages;
  descKey: keyof Messages;
}

export interface OverviewCardLayoutItem {
  id: OverviewCardId;
  visible: boolean;
  span: CardSpan;
}

export const OVERVIEW_CARDS_STORAGE_KEY = "a2a-link.overview-cards.v1";

export const OVERVIEW_CARD_REGISTRY: readonly OverviewCardDefinition[] = [
  {
    id: "agents-deck",
    icon: "terminal",
    defaultVisible: true,
    defaultSpan: "compact",
    titleKey: "cardAgentsTitle",
    descKey: "cardAgentsDesc",
  },
  {
    id: "activity-pulse",
    icon: "activity",
    defaultVisible: true,
    defaultSpan: "compact",
    titleKey: "cardPulseTitle",
    descKey: "cardPulseDesc",
  },
  {
    id: "boundary-bay",
    icon: "layers",
    defaultVisible: true,
    defaultSpan: "compact",
    titleKey: "cardBoundaryTitle",
    descKey: "cardBoundaryDesc",
  },
  {
    id: "peers-dock",
    icon: "devices",
    defaultVisible: true,
    defaultSpan: "compact",
    titleKey: "cardPeersTitle",
    descKey: "cardPeersDesc",
  },
  {
    id: "knock-doorbell",
    icon: "bell",
    defaultVisible: false,
    defaultSpan: "compact",
    titleKey: "cardKnockTitle",
    descKey: "cardKnockDesc",
  },
  {
    id: "async-transfers",
    icon: "activity",
    defaultVisible: false,
    defaultSpan: "compact",
    titleKey: "cardTransfersTitle",
    descKey: "cardTransfersDesc",
  },
  {
    id: "node-telemetry",
    icon: "overview",
    defaultVisible: false,
    defaultSpan: "compact",
    titleKey: "cardTelemetryTitle",
    descKey: "cardTelemetryDesc",
  },
] as const;

const REGISTRY_BY_ID = new Map<OverviewCardId, OverviewCardDefinition>(
  OVERVIEW_CARD_REGISTRY.map((def) => [def.id, def]),
);

export function getCardDefinition(id: OverviewCardId): OverviewCardDefinition {
  const def = REGISTRY_BY_ID.get(id);
  if (!def) {
    throw new Error(`Unknown overview card id: ${id}`);
  }
  return def;
}

export function defaultCardLayout(): OverviewCardLayoutItem[] {
  return OVERVIEW_CARD_REGISTRY.map((def) => ({
    id: def.id,
    visible: def.defaultVisible,
    span: def.defaultSpan,
  }));
}

export function sanitizeCardLayout(raw: unknown): OverviewCardLayoutItem[] {
  if (!Array.isArray(raw)) {
    return defaultCardLayout();
  }

  const seen = new Set<OverviewCardId>();
  const valid: OverviewCardLayoutItem[] = [];

  for (const entry of raw) {
    if (!entry || typeof entry !== "object") continue;
    const candidate = entry as Record<string, unknown>;
    const id = candidate.id;
    if (typeof id !== "string" || !REGISTRY_BY_ID.has(id as OverviewCardId)) continue;
    const cardId = id as OverviewCardId;
    if (seen.has(cardId)) continue;

    const def = REGISTRY_BY_ID.get(cardId)!;
    const visible = typeof candidate.visible === "boolean" ? candidate.visible : def.defaultVisible;
    const span: CardSpan =
      candidate.span === "wide" || candidate.span === "compact" ? candidate.span : def.defaultSpan;

    seen.add(cardId);
    valid.push({ id: cardId, visible, span });
  }

  // Append any newly registered cards that are not yet in stored layout
  for (const def of OVERVIEW_CARD_REGISTRY) {
    if (!seen.has(def.id)) {
      valid.push({
        id: def.id,
        visible: def.defaultVisible,
        span: def.defaultSpan,
      });
    }
  }

  return valid;
}

export function loadCardLayout(): OverviewCardLayoutItem[] {
  if (typeof window === "undefined") {
    return defaultCardLayout();
  }
  try {
    const raw = window.localStorage.getItem(OVERVIEW_CARDS_STORAGE_KEY);
    if (!raw) return defaultCardLayout();
    return sanitizeCardLayout(JSON.parse(raw));
  } catch {
    return defaultCardLayout();
  }
}

export function saveCardLayout(layout: OverviewCardLayoutItem[]): void {
  if (typeof window === "undefined") return;
  try {
    window.localStorage.setItem(OVERVIEW_CARDS_STORAGE_KEY, JSON.stringify(layout));
  } catch {
    // Ignore storage quota or restricted-context errors
  }
}

export function resetCardLayout(): OverviewCardLayoutItem[] {
  const fresh = defaultCardLayout();
  if (typeof window !== "undefined") {
    try {
      window.localStorage.removeItem(OVERVIEW_CARDS_STORAGE_KEY);
    } catch {
      // Ignore storage errors
    }
  }
  return fresh;
}

export function toggleCardVisible(
  layout: OverviewCardLayoutItem[],
  id: OverviewCardId,
): OverviewCardLayoutItem[] {
  return layout.map((item) => (item.id === id ? { ...item, visible: !item.visible } : item));
}

export function toggleCardSpan(
  layout: OverviewCardLayoutItem[],
  id: OverviewCardId,
): OverviewCardLayoutItem[] {
  return layout.map((item) =>
    item.id === id ? { ...item, span: item.span === "wide" ? "compact" : "wide" } : item,
  );
}

/**
 * Moves a visible card earlier (-1) or later (+1) relative to its adjacent visible sibling.
 */
export function moveVisibleCard(
  layout: OverviewCardLayoutItem[],
  id: OverviewCardId,
  delta: -1 | 1,
): OverviewCardLayoutItem[] {
  const visibleIndices = layout
    .map((item, idx) => (item.visible ? idx : -1))
    .filter((idx) => idx >= 0);

  const posInVisible = visibleIndices.findIndex((idx) => layout[idx].id === id);
  if (posInVisible < 0) return layout;

  const targetVisiblePos = posInVisible + delta;
  if (targetVisiblePos < 0 || targetVisiblePos >= visibleIndices.length) {
    return layout;
  }

  const fromIdx = visibleIndices[posInVisible];
  const toIdx = visibleIndices[targetVisiblePos];
  const next = [...layout];
  const [moved] = next.splice(fromIdx, 1);
  next.splice(toIdx, 0, moved);
  return next;
}

export function reorderCard(
  layout: OverviewCardLayoutItem[],
  sourceId: OverviewCardId,
  targetId: OverviewCardId,
): OverviewCardLayoutItem[] {
  if (sourceId === targetId) return layout;
  const fromIdx = layout.findIndex((item) => item.id === sourceId);
  const toIdx = layout.findIndex((item) => item.id === targetId);
  if (fromIdx < 0 || toIdx < 0) return layout;
  const next = [...layout];
  const [moved] = next.splice(fromIdx, 1);
  next.splice(toIdx, 0, moved);
  return next;
}
