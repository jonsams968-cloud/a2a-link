/**
 * Svelte 5 attachment that mounts the element directly under `document.body`
 * so `position: fixed` tooltips and modal backdrops escape ancestor `transform`,
 * `overflow`, `backdrop-filter`, or stacking-context containing blocks.
 */
export function portal(node: HTMLElement): () => void {
  if (typeof document !== "undefined" && node.parentNode !== document.body) {
    document.body.appendChild(node);
  }
  return () => {
    if (node.parentNode) {
      node.parentNode.removeChild(node);
    }
  };
}
