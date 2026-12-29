<script lang="ts">
  import Icon from "./Icon.svelte";
  import { registerEscapeHandler } from "../lib/escape";
  import { formatClockTime } from "../lib/humanize";
  import { portal } from "../lib/portal";
  import { encodeQrSvgData } from "../lib/qr";
  import type { Messages } from "../lib/i18n";

  interface Props {
    open: boolean;
    m: Messages;
    onClose: () => void;
    onCreatePairing: (
      ttl: string,
      allowLoopback: boolean,
    ) => Promise<{ pairing_id: string; code: string; expires_at: string }>;
    onAcceptPairing: (
      code: string,
      allowLoopback: boolean,
    ) => Promise<{ peer_org_id: string; kind: string; ack_code?: string }>;
  }

  let { open, m, onClose, onCreatePairing, onAcceptPairing }: Props = $props();

  let modalTab = $state<"create" | "accept">("create");
  let ttl = $state("5m");
  let allowLoopback = $state(false);
  let offerResult = $state<{ pairing_id: string; code: string; expires_at: string } | null>(null);
  let acceptInput = $state("");
  let acceptResult = $state<{ peer_org_id: string; kind: string; ack_code?: string } | null>(null);
  let copiedKey = $state<string | null>(null);
  let modalBusy = $state(false);
  let modalError = $state<string | null>(null);

  let activeQrCode = $derived(
    modalTab === "create" ? offerResult?.code : acceptResult?.ack_code,
  );
  let qrData = $derived(activeQrCode ? encodeQrSvgData(activeQrCode) : null);

  $effect(() => {
    if (!open) {
      modalError = null;
      copiedKey = null;
      return;
    }
    return registerEscapeHandler(60, onClose);
  });

  async function copyText(text: string, key: string) {
    try {
      await navigator.clipboard.writeText(text);
      copiedKey = key;
      window.setTimeout(() => {
        if (copiedKey === key) copiedKey = null;
      }, 1800);
    } catch {
      modalError = m.toastClipboardError;
    }
  }

  async function handleGenerate() {
    modalBusy = true;
    modalError = null;
    try {
      offerResult = await onCreatePairing(ttl, allowLoopback);
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function handleAccept() {
    const trimmed = acceptInput.trim();
    if (!trimmed) return;
    modalBusy = true;
    modalError = null;
    try {
      acceptResult = await onAcceptPairing(trimmed, allowLoopback);
      acceptInput = "";
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }
</script>

{#if open}
  <div
    {@attach portal}
    class="modal-backdrop"
    role="presentation"
    onclick={(e) => {
      if (e.target === e.currentTarget) onClose();
    }}
  >
    <div
      class="modal-card"
      role="dialog"
      aria-modal="true"
      aria-label={m.pairModalTitle}
      tabindex="-1"
    >
      <div class="modal-head">
        <h2 class="ts-title">{m.pairModalTitle}</h2>
        <button type="button" class="icon-close" aria-label={m.pairClose} onclick={onClose}>
          <Icon name="x" size={15} />
        </button>
      </div>

      <div class="modal-tabs" role="tablist">
        <span
          class="mtab-pill"
          style="transform: translateX({modalTab === 'accept' ? '100%' : '0%'});"
          aria-hidden="true"
        ></span>
        <button
          type="button"
          role="tab"
          aria-selected={modalTab === "create"}
          class={["mtab", modalTab === "create" && "active"]}
          onclick={() => {
            modalTab = "create";
            modalError = null;
          }}
        >
          {m.pairTabCreate}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={modalTab === "accept"}
          class={["mtab", modalTab === "accept" && "active"]}
          onclick={() => {
            modalTab = "accept";
            modalError = null;
          }}
        >
          {m.pairTabAccept}
        </button>
      </div>

      <div class="modal-body">
        {#if modalTab === "create"}
          <div class="ttl-row">
            <span class="ttl-label">{m.pairTtlLabel}</span>
            <div class="ttl-group">
              {#each ["5m", "15m", "1h", "24h"] as opt}
                <button
                  type="button"
                  class={["ttl-opt", ttl === opt && "active"]}
                  onclick={() => (ttl = opt)}
                >
                  {opt}
                </button>
              {/each}
            </div>
          </div>

          <button
            type="button"
            class="ts-button full-btn"
            disabled={modalBusy}
            onclick={() => void handleGenerate()}
          >
            <Icon name="qr" size={14} />
            <span>{offerResult ? m.pairRegenerateBtn : m.pairGenerateBtn}</span>
          </button>

          {#if offerResult}
            <div class="qr-panel">
              <div class="qr-meta">
                <span class="nums">
                  {m.pairValidUntil} {formatClockTime(offerResult.expires_at)}
                </span>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  onclick={() => void copyText(offerResult!.code, "offer")}
                >
                  <Icon name={copiedKey === "offer" ? "check" : "copy"} size={13} />
                  <span>{copiedKey === "offer" ? m.pairCopied : m.pairCopyCode}</span>
                </button>
              </div>

              {#if qrData}
                <div class="qr-frame">
                  <svg viewBox={qrData.viewBox} class="qr-svg" role="img" aria-label={m.pairModalTitle}>
                    <rect width={qrData.size} height={qrData.size} fill="#ffffff" />
                    <path d={qrData.path} fill="#18191c" />
                  </svg>
                </div>
              {/if}

              <textarea readonly rows="2" value={offerResult.code} class="field mono code-readonly"></textarea>
            </div>
          {/if}
        {:else}
          <label class="field-col">
            <span>{m.pairInputLabel}</span>
            <textarea
              rows="3"
              spellcheck="false"
              bind:value={acceptInput}
              placeholder={m.pairInputPlaceholder}
              class="field mono"
            ></textarea>
          </label>

          <button
            type="button"
            class="ts-button full-btn"
            disabled={modalBusy}
            onclick={() => void handleAccept()}
          >
            {m.pairAcceptBtn}
          </button>

          {#if acceptResult}
            <div class="ack-panel">
              <strong>{m.pairTrustedSuccess}: {acceptResult.peer_org_id}</strong>
              {#if acceptResult.ack_code}
                <p>{m.pairAckHint}</p>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  onclick={() => void copyText(acceptResult!.ack_code!, "ack")}
                >
                  <Icon name={copiedKey === "ack" ? "check" : "copy"} size={13} />
                  <span>{copiedKey === "ack" ? m.pairCopied : m.pairCopyAck}</span>
                </button>
              {/if}
            </div>
          {/if}
        {/if}

        <label class="loopback-opt">
          <input type="checkbox" bind:checked={allowLoopback} />
          <span>{m.pairLoopbackOption}</span>
        </label>

        {#if modalError}
          <div class="modal-err" role="alert">{modalError}</div>
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-4);
    background: var(--sheet-backdrop);
    backdrop-filter: blur(10px);
    -webkit-backdrop-filter: blur(10px);
    animation: modal-fade 160ms var(--ease-out-quart) backwards;
  }

  .modal-card {
    width: 100%;
    max-width: 424px;
    border-radius: var(--radius-xl);
    background: var(--surface);
    box-shadow: var(--shadow-modal);
    overflow: hidden;
    animation: modal-enter 220ms var(--ease-out-quart) backwards;
  }

  @keyframes modal-fade {
    from {
      opacity: 0;
    }
    to {
      opacity: 1;
    }
  }

  @keyframes modal-enter {
    from {
      opacity: 0;
      transform: translateY(-6px) scale(0.96);
    }
    to {
      opacity: 1;
      transform: translateY(0) scale(1);
    }
  }

  .modal-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px 14px 18px;
    border-bottom: 1px solid var(--line);
  }

  .modal-head h2 {
    margin: 0;
    font-size: 14.5px;
  }

  .icon-close {
    width: 28px;
    height: 28px;
    border-radius: var(--radius-md);
    display: grid;
    place-items: center;
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .icon-close:hover {
    background: var(--hover);
    color: var(--ink);
  }

  .modal-tabs {
    position: relative;
    display: grid;
    grid-template-columns: 1fr 1fr;
    margin: 14px 16px 0;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .mtab-pill {
    position: absolute;
    top: 2px;
    left: 2px;
    width: calc(50% - 2px);
    height: 28px;
    border-radius: var(--radius-sm);
    background: var(--surface);
    box-shadow: var(--shadow-active-nav);
    pointer-events: none;
    transition: transform 220ms var(--ease-spring-snappy);
  }

  .mtab {
    position: relative;
    z-index: 1;
    height: 28px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    color: var(--muted);
    transition: color 140ms var(--ease-out-quint);
  }

  .mtab.active {
    color: var(--ink);
    font-weight: var(--weight-medium);
  }

  .modal-body {
    padding: 16px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }

  .ttl-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .ttl-label {
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .ttl-group {
    display: flex;
    align-items: center;
    gap: 4px;
  }

  .ttl-opt {
    padding: 4px 10px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    color: var(--muted);
    background: var(--rail);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .ttl-opt.active {
    background: var(--ink);
    color: var(--surface);
    font-weight: var(--weight-medium);
  }

  .full-btn {
    width: 100%;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .qr-panel {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .qr-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .qr-frame {
    display: flex;
    justify-content: center;
    padding: 10px;
    border-radius: var(--radius-md);
    background: #ffffff;
  }

  .qr-svg {
    width: 164px;
    height: 164px;
    display: block;
  }

  .code-readonly {
    font-size: var(--text-meta);
    resize: none;
  }

  .ack-panel {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--ok-soft);
    font-size: var(--text-sub);
  }

  .ack-panel p {
    margin: 0;
    color: var(--ink-2);
  }

  .loopback-opt {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .modal-err {
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent-line);
    font-size: var(--text-sub);
  }
</style>
