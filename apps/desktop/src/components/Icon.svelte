<script lang="ts">
  export type IconName =
    | "brand"
    | "approvals"
    | "audit"
    | "devices"
    | "capabilities"
    | "settings"
    | "search"
    | "refresh"
    | "pause"
    | "play"
    | "plus"
    | "copy"
    | "check"
    | "x"
    | "chevron"
    | "sun"
    | "moon"
    | "sidebar"
    | "qr"
    | "trash"
    | "globe";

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
  {#if name === "brand"}
    <path d="M2.5 11.5L6.2 4.5h3.6l3.7 7" />
    <path d="M4.6 8.8h6.8" />
  {:else if name === "approvals"}
    <path d="M8 2L13 4.2V8c0 3-2.1 5.1-5 6-2.9-.9-5-3-5-6V4.2L8 2z" />
    <path d="M5.8 8.2l1.5 1.5 3-3.2" />
  {:else if name === "audit"}
    <path d="M3 4h10M3 8h10M3 12h6.5" />
    <circle cx="12.2" cy="11.8" r="1.4" />
  {:else if name === "devices"}
    <rect x="2" y="3" width="12" height="8" rx="1.5" />
    <path d="M5.5 13.2h5" />
  {:else if name === "capabilities"}
    <rect x="4.5" y="4.5" width="7" height="7" rx="1.2" />
    <path d="M6.5 2v2.5M9.5 2v2.5M6.5 11.5V14M9.5 11.5V14M2 6.5h2.5M2 9.5h2.5M11.5 6.5H14M11.5 9.5H14" />
  {:else if name === "settings"}
    <circle cx="8" cy="8" r="2.2" />
    <path d="M8 2.2v1.6M8 12.2v1.6M2.2 8h1.6M12.2 8h1.6M3.9 3.9l1.1 1.1M11 11l1.1 1.1M12.1 3.9L11 5M5 11l-1.1 1.1" />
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
  {:else if name === "sun"}
    <circle cx="8" cy="8" r="2.7" />
    <path d="M8 1.8v1.4M8 12.8v1.4M1.8 8h1.4M12.8 8h1.4M3.6 3.6l1 1M11.4 11.4l1 1M12.4 3.6l-1 1M4.6 11.4l-1 1" />
  {:else if name === "moon"}
    <path d="M12.8 9.6A5.2 5.2 0 1 1 6.4 3.2a4.1 4.1 0 0 0 6.4 6.4z" />
  {:else if name === "sidebar"}
    <rect x="2" y="2.5" width="12" height="11" rx="1.6" />
    <path d="M6 2.5v11" />
  {:else if name === "qr"}
    <rect x="2.5" y="2.5" width="4" height="4" rx="0.6" />
    <rect x="9.5" y="2.5" width="4" height="4" rx="0.6" />
    <rect x="2.5" y="9.5" width="4" height="4" rx="0.6" />
    <path d="M9.5 9.5h1.5v1.5M13.5 9.5v4h-4" />
  {:else if name === "trash"}
    <path d="M3 4.5h10M6 4.5V3h4v1.5M4.5 4.5l.6 8.5h5.8l.6-8.5" />
  {:else if name === "globe"}
    <circle cx="8" cy="8" r="5.5" />
    <path d="M2.6 8h10.8M8 2.5c1.6 1.5 2.4 3.4 2.4 5.5S9.6 12 8 13.5C6.4 12 5.6 10.1 5.6 8S6.4 4 8 2.5z" />
  {/if}
</svg>
