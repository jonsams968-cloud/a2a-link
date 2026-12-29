<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon, { type IconName } from "./Icon.svelte";
  import { pointerSurface } from "../lib/pointer";
  import type { CardSpan, OverviewCardId } from "../lib/cards";
  import type { Messages } from "../lib/i18n";

  interface Props {
    cardId: OverviewCardId;
    title: string;
    icon: IconName;
    badge?: string | number;
    span: CardSpan;
    editing: boolean;
    canMovePrev: boolean;
    canMoveNext: boolean;
    isDragging?: boolean;
    isDragOver?: boolean;
    m: Messages;
    headerAction?: Snippet;
    children: Snippet;
    footer?: Snippet;
    onToggleSpan: () => void;
    onHide: () => void;
    onMovePrev: () => void;
    onMoveNext: () => void;
    onDragStart: (e: DragEvent) => void;
    onDragOver: (e: DragEvent) => void;
    onDragLeave: () => void;
    onDrop: (e: DragEvent) => void;
    onDragEnd: () => void;
  }

  let {
    cardId,
    title,
    icon,
    badge,
    span,
    editing,
    canMovePrev,
    canMoveNext,
    isDragging = false,
    isDragOver = false,
    m,
    headerAction,
    children,
    footer,
    onToggleSpan,
    onHide,
    onMovePrev,
    onMoveNext,
    onDragStart,
    onDragOver,
    onDragLeave,
    onDrop,
    onDragEnd,
  }: Props = $props();
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<article
  class={[
    "overview-card",
    "sheen-surface",
    span === "wide" ? "span-12" : "span-6",
    editing && "editing",
    isDragging && "dragging",
    isDragOver && "drag-over",
  ]}
  {@attach pointerSurface}
  data-card-id={cardId}
  data-card-span={span}
  aria-label={title}
  draggable={editing}
  ondragstart={onDragStart}
  ondragover={onDragOver}
  ondragleave={onDragLeave}
  ondrop={onDrop}
  ondragend={onDragEnd}
>
  <header class="card-head">
    <div class="card-head-left">
      <span class="card-icon" aria-hidden="true">
        <Icon name={icon} size={13} />
      </span>
      <h2 class="card-title">{title}</h2>
      {#if badge !== undefined && badge !== ""}
        <span class="card-badge nums">{badge}</span>
      {/if}
    </div>

    <div class="card-head-right">
      {#if editing}
        <div class="card-edit-controls" role="group" aria-label={`${m.deckEditControlsLabel} · ${title}`}>
          <button
            type="button"
            class="ctrl-icon-btn"
            disabled={!canMovePrev}
            aria-label={`${m.deckMovePrev} ${title}`}
            onclick={onMovePrev}
          >
            <Icon name="arrow-left" size={12} />
          </button>
          <button
            type="button"
            class="ctrl-icon-btn"
            disabled={!canMoveNext}
            aria-label={`${m.deckMoveNext} ${title}`}
            onclick={onMoveNext}
          >
            <Icon name="arrow-right" size={12} />
          </button>
          <button
            type="button"
            class="ctrl-pill-btn"
            aria-label={`${m.deckToggleSpan} ${title}`}
            onclick={onToggleSpan}
          >
            {span === "wide" ? m.deckSpanWide : m.deckSpanCompact}
          </button>
          <button
            type="button"
            class="ctrl-icon-btn danger"
            aria-label={`${m.deckHideCard} ${title}`}
            onclick={onHide}
          >
            <Icon name="x" size={12} />
          </button>
        </div>
      {:else if headerAction}
        {@render headerAction()}
      {/if}
    </div>
  </header>

  <div class="card-body">
    {@render children()}
  </div>

  {#if footer}
    <footer class="card-footer">
      {@render footer()}
    </footer>
  {/if}
</article>

<style>
  .overview-card {
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: var(--shadow-card);
    overflow: hidden;
    display: flex;
    flex-direction: column;
    min-width: 0;
    transition: box-shadow 180ms var(--ease-out-quart), opacity 160ms var(--ease-out-quint),
      transform 180ms var(--ease-out-quart);
  }

  .span-6 {
    grid-column: span 6;
  }

  .span-12 {
    grid-column: span 12;
  }

  .overview-card.editing {
    box-shadow: 0 0 0 1px var(--line-strong), 0 2px 8px rgba(20, 24, 32, 0.05);
    cursor: grab;
  }

  .overview-card.editing:active {
    cursor: grabbing;
  }

  .overview-card.dragging {
    opacity: 0.52;
    transform: scale(0.992);
  }

  .overview-card.drag-over {
    box-shadow: 0 0 0 1.5px var(--ink), 0 8px 24px rgba(15, 20, 30, 0.08);
    outline: 1.5px dashed var(--focus-border);
    outline-offset: 2px;
  }

  .card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    height: 46px;
    padding: 0 16px;
    border-bottom: 1px solid var(--line-soft);
    flex: none;
  }

  .card-head-left {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }

  .card-icon {
    width: 22px;
    height: 22px;
    border-radius: var(--radius-sm);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    color: var(--ink-2);
    display: grid;
    place-items: center;
    flex: none;
  }

  .card-title {
    margin: 0;
    font-size: var(--text-section);
    font-weight: var(--weight-title);
    line-height: 1;
    color: var(--ink);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .card-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    min-width: 20px;
    height: 18px;
    padding: 0 6px;
    border-radius: 999px;
    background: var(--rail);
    font-size: 11px;
    font-weight: var(--weight-medium);
    color: var(--muted);
    flex: none;
  }

  .card-head-right {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex: none;
  }

  .card-edit-controls {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }

  .ctrl-icon-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--radius-sm);
    display: grid;
    place-items: center;
    color: var(--muted);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .ctrl-icon-btn:not(:disabled):hover {
    background: var(--hover);
    color: var(--ink);
  }

  .ctrl-icon-btn.danger:not(:disabled):hover {
    background: var(--accent-soft);
    color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent-line);
  }

  .ctrl-pill-btn {
    height: 24px;
    padding: 0 8px;
    border-radius: var(--radius-sm);
    font-size: 11px;
    font-weight: var(--weight-medium);
    line-height: 1;
    color: var(--ink-2);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    white-space: nowrap;
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .ctrl-pill-btn:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .card-body {
    flex: 1;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    min-height: 164px;
  }

  .card-footer {
    flex: none;
    padding: 10px 16px;
    border-top: 1px solid var(--line-soft);
    background: var(--surface-subtle);
  }

  @media (max-width: 780px) {
    .span-6,
    .span-12 {
      grid-column: span 12;
    }
  }
</style>
