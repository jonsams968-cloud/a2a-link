<script lang="ts">
  export type IconName =
    | "overview"
    | "access"
    | "audit"
    | "devices"
    | "settings"
    | "more"
    | "search"
    | "refresh"
    | "pause"
    | "play"
    | "plus"
    | "copy"
    | "check"
    | "x"
    | "chevron"
    | "arrow-right"
    | "arrow-left"
    | "folder"
    | "cpu"
    | "sun"
    | "moon"
    | "qr"
    | "download"
    | "image"
    | "trash"
    | "globe"
    | "layout"
    | "terminal"
    | "activity"
    | "layers"
    | "bell"
    | "shield";

  let { name, size = 15 }: { name: IconName; size?: number } = $props();
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 16 16"
  fill="none"
  stroke="currentColor"
  stroke-width="1.5"
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  style="flex: none; display: block;"
>
  {#if name === "overview"}
    <path d="M8 2L13 4.2V8c0 3-2.1 5.1-5 6-2.9-.9-5-3-5-6V4.2L8 2z" />
    <path d="M5.8 8.2l1.5 1.5 3-3.2" />
  {:else if name === "access"}
    <circle cx="5.8" cy="8" r="2.6" />
    <path d="M8.4 8h5.2M11.6 8v2.2M13.6 8v1.6" />
  {:else if name === "audit"}
    <path d="M3 4h10M3 8h10M3 12h6.5" />
    <circle cx="12.2" cy="11.8" r="1.4" />
  {:else if name === "devices"}
    <rect x="2" y="3" width="12" height="8" rx="1.5" />
    <path d="M5.5 13.2h5" />
  {:else if name === "settings"}
    <circle cx="8" cy="8" r="2.2" />
    <path d="M8 2.2v1.6M8 12.2v1.6M2.2 8h1.6M12.2 8h1.6M3.9 3.9l1.1 1.1M11 11l1.1 1.1M12.1 3.9L11 5M5 11l-1.1 1.1" />
  {:else if name === "more"}
    <circle cx="3.5" cy="8" r="1.15" fill="currentColor" stroke="none" />
    <circle cx="8" cy="8" r="1.15" fill="currentColor" stroke="none" />
    <circle cx="12.5" cy="8" r="1.15" fill="currentColor" stroke="none" />
  {:else if name === "search"}
    <circle cx="7" cy="7" r="4.2" />
    <path d="M10.2 10.2L13.5 13.5" />
  {:else if name === "refresh"}
    <path d="M13.2 8a5.2 5.2 0 1 1-1.3-3.4" />
    <path d="M13.2 2.5v2.7h-2.7" />
  {:else if name === "pause"}
    <rect x="4" y="3.5" width="2.8" height="9" rx="0.8" />
    <rect x="9.2" y="3.5" width="2.8" height="9" rx="0.8" />
  {:else if name === "play"}
    <path d="M5 3.4l8 4.6-8 4.6V3.4z" />
  {:else if name === "plus"}
    <path d="M8 3.2v9.6M3.2 8h9.6" />
  {:else if name === "copy"}
    <rect x="5.5" y="5.5" width="8" height="8" rx="1.3" />
    <path d="M10.5 5.5V3.8A1.3 1.3 0 0 0 9.2 2.5H3.8A1.3 1.3 0 0 0 2.5 3.8v5.4a1.3 1.3 0 0 0 1.3 1.3h1.7" />
  {:else if name === "check"}
    <path d="M3.2 8.4l3.1 3.1 6.5-6.8" />
  {:else if name === "x"}
    <path d="M4 4l8 8M12 4l-8 8" />
  {:else if name === "chevron"}
    <path d="M4.5 6.2L8 9.8l3.5-3.6" />
  {:else if name === "arrow-right"}
    <path d="M3.5 8h9M9 4.5L12.5 8 9 11.5" />
  {:else if name === "arrow-left"}
    <path d="M12.5 8h-9M7 4.5L3.5 8 7 11.5" />
  {:else if name === "folder"}
    <path d="M2.2 4.5A1.2 1.2 0 0 1 3.4 3.3h2.9l1.4 1.5h4.9a1.2 1.2 0 0 1 1.2 1.2v5.6a1.2 1.2 0 0 1-1.2 1.2H3.4a1.2 1.2 0 0 1-1.2-1.2V4.5z" />
  {:else if name === "cpu"}
    <rect x="4.2" y="4.2" width="7.6" height="7.6" rx="1.3" />
    <path d="M6.3 2v2.2M9.7 2v2.2M6.3 11.8V14M9.7 11.8V14M2 6.3h2.2M2 9.7h2.2M11.8 6.3H14M11.8 9.7H14" />
  {:else if name === "sun"}
    <circle cx="8" cy="8" r="2.7" />
    <path d="M8 1.8v1.4M8 12.8v1.4M1.8 8h1.4M12.8 8h1.4M3.6 3.6l1 1M11.4 11.4l1 1M12.4 3.6l-1 1M4.6 11.4l-1 1" />
  {:else if name === "moon"}
    <path d="M12.8 9.6A5.2 5.2 0 1 1 6.4 3.2a4.1 4.1 0 0 0 6.4 6.4z" />
  {:else if name === "qr"}
    <rect x="2.5" y="2.5" width="4" height="4" rx="0.6" />
    <rect x="9.5" y="2.5" width="4" height="4" rx="0.6" />
    <rect x="2.5" y="9.5" width="4" height="4" rx="0.6" />
    <path d="M9.5 9.5h1.5v1.5M13.5 9.5v4h-4" />
  {:else if name === "download"}
    <path d="M8 2.5v7.2M5.2 7.2L8 10l2.8-2.8M2.8 12.8h10.4" />
  {:else if name === "image"}
    <rect x="2.2" y="3" width="11.6" height="10" rx="1.6" />
    <circle cx="5.6" cy="6.2" r="1" fill="currentColor" stroke="none" />
    <path d="M3.2 11.4l3-2.9 2.2 2.1 1.8-1.7 2.6 2.5" />
  {:else if name === "trash"}
    <path d="M3 4.5h10M6 4.5V3h4v1.5M4.5 4.5l.6 8.5h5.8l.6-8.5" />
  {:else if name === "globe"}
    <circle cx="8" cy="8" r="5.5" />
    <path d="M2.6 8h10.8M8 2.5c1.6 1.5 2.4 3.4 2.4 5.5S9.6 12 8 13.5C6.4 12 5.6 10.1 5.6 8S6.4 4 8 2.5z" />
  {:else if name === "layout"}
    <rect x="2.2" y="2.2" width="4.8" height="4.8" rx="1" />
    <rect x="9" y="2.2" width="4.8" height="4.8" rx="1" />
    <rect x="2.2" y="9" width="4.8" height="4.8" rx="1" />
    <rect x="9" y="9" width="4.8" height="4.8" rx="1" />
  {:else if name === "terminal"}
    <rect x="2" y="3" width="12" height="10" rx="1.6" />
    <path d="M4.8 6.5L7 8.4l-2.2 1.9M8.5 10.3h2.7" />
  {:else if name === "activity"}
    <path d="M2 8.5h2.5l1.6-4.2 3 7.4 1.8-3.2H14" />
  {:else if name === "layers"}
    <path d="M8 2.6L13.6 5.6 8 8.6 2.4 5.6 8 2.6z" />
    <path d="M2.4 8.6L8 11.6l5.6-3M2.4 11.2L8 14.2l5.6-3" />
  {:else if name === "bell"}
    <path d="M4.2 6.8a3.8 3.8 0 117.6 0c0 2.5.9 3.6 1.4 4.2H2.8c.5-.6 1.4-1.7 1.4-4.2z" />
    <path d="M6.7 13.2a1.4 1.4 0 002.6 0" />
  {:else if name === "shield"}
    <path d="M8 2.2l4.8 1.9v3.6c0 3-2 5-4.8 6.1-2.8-1.1-4.8-3.1-4.8-6.1V4.1L8 2.2z" />
  {/if}
</svg>
