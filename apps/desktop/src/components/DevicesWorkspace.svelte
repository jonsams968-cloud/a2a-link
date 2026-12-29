<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import { portal } from "../lib/portal";
  import { formatClockTime, formatFutureExpiry, formatPeerDisplayName } from "../lib/humanize";
  import { encodeQrSvgData } from "../lib/qr";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, PairingRecord, TrustedPeer } from "../types/a2a";

  interface Props {
    peers: TrustedPeer[];
    pairings: PairingRecord[];
    pairModalOpen: boolean;
    locale: AppLocale;
    m: Messages;
    onOpenPairModal: () => void;
    onClosePairModal: () => void;
    onRevokePeer: (orgId: string) => Promise<void>;
    onCreatePairing: (
      ttl: string,
      allowLoopback: boolean,
    ) => Promise<{ pairing_id: string; code: string; expires_at: string }>;
    onAcceptPairing: (
      code: string,
      allowLoopback: boolean,
    ) => Promise<{ peer_org_id: string; kind: string; ack_code?: string }>;
    onRevokePairing: (pairingId: string) => Promise<void>;
  }

  let {
    peers,
    pairings,
    pairModalOpen,
    locale,
    m,
    onOpenPairModal,
    onClosePairModal,
    onRevokePeer,
    onCreatePairing,
    onAcceptPairing,
    onRevokePairing,
  }: Props = $props();

  let selectedOrgId = $state<string | null>(null);
  let showTechIds = $state(false);
  let modalTab = $state<"create" | "accept">("create");
  let ttl = $state("5m");
  let allowLoopback = $state(false);
  let offerResult = $state<{ pairing_id: string; code: string; expires_at: string } | null>(null);
  let acceptInput = $state("");
  let acceptResult = $state<{ peer_org_id: string; kind: string; ack_code?: string } | null>(null);
  let copiedKey = $state<string | null>(null);
  let busy = $state(false);
  let modalError = $state<string | null>(null);

  $effect(() => {
    if (peers.length > 0) {
      if (!selectedOrgId || !peers.some((p) => p.org_id === selectedOrgId)) {
        selectedOrgId = peers[0].org_id;
        showTechIds = false;
      }
    } else {
      selectedOrgId = null;
      showTechIds = false;
    }
  });

  let selectedPeer = $derived(
    peers.find((p) => p.org_id === selectedOrgId) ?? peers[0] ?? null,
  );

  let peerRows = $derived(
    peers.map((peer) => ({
      peer,
      caps: peerCapabilities(peer),
      isSelected: selectedPeer?.org_id === peer.org_id,
    })),
  );

  let selectedPeerCaps = $derived(selectedPeer ? peerCapabilities(selectedPeer) : []);

  let pendingPairings = $derived(
    pairings.filter((p) => p.status === "pending" && !p.expired),
  );

  let activeQrCode = $derived(
    modalTab === "create" ? offerResult?.code : acceptResult?.ack_code,
  );

  let qrData = $derived(activeQrCode ? encodeQrSvgData(activeQrCode) : null);

  function peerCapabilities(peer: TrustedPeer): string[] {
    const caps: string[] = [];
    if (peer.surface_descriptor) caps.push(locale === "en" ? "Read-only folders" : "只读目录");
    if (peer.agent_surface?.selected_agents?.length) {
      caps.push(
        locale === "en"
          ? `Agents (${peer.agent_surface.selected_agents.length})`
          : `AI 助手 (${peer.agent_surface.selected_agents.length})`,
      );
    }
    if (peer.compute_surface?.jobs?.length) {
      caps.push(
        locale === "en"
          ? `Compute (${peer.compute_surface.jobs.length})`
          : `受控算力 (${peer.compute_surface.jobs.length})`,
      );
    }
    return caps;
  }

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
    busy = true;
    modalError = null;
    try {
      offerResult = await onCreatePairing(ttl, allowLoopback);
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      busy = false;
    }
  }

  async function handleAccept() {
    const trimmed = acceptInput.trim();
    if (!trimmed) return;
    busy = true;
    modalError = null;
    try {
      acceptResult = await onAcceptPairing(trimmed, allowLoopback);
      acceptInput = "";
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      busy = false;
    }
  }

  function onWindowKeydown(e: KeyboardEvent) {
    if (pairModalOpen && e.key === "Escape") {
      e.preventDefault();
      onClosePairModal();
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

<div class="workspace-split">
  <section class="workspace-main" aria-label={m.devicesHeading}>
    <div class="head-bar">
      <span class="head-meta nums">
        {peers.length} {m.approvalsTelemetryPeers}
      </span>
      <button type="button" class="btn btn-primary btn-sm" onclick={onOpenPairModal}>
        <Icon name="plus" size={14} />
        <span>{m.devicesPairButton}</span>
      </button>
    </div>

    {#if peers.length === 0}
      <div class="empty-block">
        <p class="empty-title">{m.devicesEmptyTitle}</p>
        <p class="empty-desc">{m.devicesEmptyBody}</p>
      </div>
    {:else}
      <div class="table-head peer-cols">
        <span>{m.colDevice}</span>
        <span>{m.devicesAuthorizedCaps}</span>
        <span class="right">{m.colStatus}</span>
      </div>

      <div class="table-body">
        {#each peerRows as row (row.peer.org_id)}
          <button
            type="button"
            class={["table-row", "peer-cols", row.isSelected && "selected-neutral"]}
            onclick={() => {
              selectedOrgId = row.peer.org_id;
              showTechIds = false;
            }}
          >
            <span class="cell-primary truncate">{formatPeerDisplayName(row.peer, locale)}</span>
            <span class="cell-muted truncate">{row.caps.join(" · ") || "-"}</span>
            <span class="cell-status right">
              <span
                class={["dot", row.peer.online === true ? "dot-ok" : "dot-muted"]}
              ></span>
              <span>
                {row.peer.online === true
                  ? m.devicesStateOnline
                  : row.peer.online === false
                    ? m.devicesStateOffline
                    : m.devicesStateTrusted}
              </span>
            </span>
          </button>
        {/each}
      </div>
    {/if}

    {#if pendingPairings.length > 0}
      <div class="sub-section">
        <h2 class="sub-h2">{m.devicesPendingPairings} ({pendingPairings.length})</h2>
        <div class="pairing-list">
          {#each pendingPairings as item (item.pairing_id)}
            <div class="pairing-row">
              <span class="mono">{item.pairing_id}</span>
              <span class="cell-muted nums">{formatFutureExpiry(item.expires_at, locale)}</span>
              <button
                type="button"
                class="btn btn-sm btn-ghost"
                onclick={() => void onRevokePairing(item.pairing_id)}
              >
                {m.devicesVoidPairing}
              </button>
            </div>
          {/each}
        </div>
      </div>
    {/if}
  </section>

  <!-- Right Device Inspector -->
  <aside class="workspace-inspector" aria-label="Device details">
    {#if selectedPeer}
      <div class="inspector-body">
        <div class="insp-top">
          <span class="insp-status">
            <span class={["dot", selectedPeer.online === true ? "dot-ok" : "dot-muted"]}></span>
            <span>
              {selectedPeer.online === true
                ? m.devicesStateOnline
                : selectedPeer.online === false
                  ? m.devicesStateOffline
                  : m.devicesStateTrusted}
            </span>
          </span>
        </div>

        <h2 class="ts-title insp-name">{formatPeerDisplayName(selectedPeer, locale)}</h2>

        <dl class="facts-grid">
          <dt>{m.devicesAuthorizedCaps}</dt>
          <dd>{selectedPeerCaps.join(locale === "en" ? ", " : "、") || "-"}</dd>
          <dt>{m.colDevice}</dt>
          <dd class="mono truncate">{selectedPeer.org_id.replace(/^org:/, "")}</dd>
        </dl>

        <div class="tech-wrap">
          <button
            type="button"
            class="tech-toggle"
            aria-expanded={showTechIds}
            onclick={() => (showTechIds = !showTechIds)}
          >
            <span>{m.devicesTechIds}</span>
            <span class={["chev", showTechIds && "open"]}>
              <Icon name="chevron" size={13} />
            </span>
          </button>

          <Collapsible open={showTechIds}>
            <pre class="code-block" data-selectable="true">{`org_id:      ${selectedPeer.org_id}
instance_id: ${selectedPeer.instance_id || "-"}
harness_id:  ${selectedPeer.harness_id || "a2a-node"}
org_key_id:  ${selectedPeer.org_key_id || "-"}
fingerprint: ${selectedPeer.key_fingerprint || "-"}`}</pre>
          </Collapsible>
        </div>
      </div>

      <div class="inspector-footer">
        <button
          type="button"
          class="btn btn-danger-outline btn-lg"
          onclick={() => void onRevokePeer(selectedPeer.org_id)}
        >
          {m.devicesRevoke}
        </button>
      </div>
    {:else}
      <div class="inspector-body empty-insp">{m.selectItemPrompt}</div>
    {/if}
  </aside>
</div>

<!-- Centered Pairing Modal -->
{#if pairModalOpen}
  <div
    {@attach portal}
    class="modal-backdrop"
    role="presentation"
    onclick={(e) => {
      if (e.target === e.currentTarget) onClosePairModal();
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
        <button type="button" class="icon-close" aria-label={m.pairClose} onclick={onClosePairModal}>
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
            disabled={busy}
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
          <label class="field-stack">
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
            disabled={busy}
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
          <div class="modal-err">{modalError}</div>
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .head-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    min-height: 44px;
    padding: var(--space-2) var(--space-4);
    border-bottom: 1px solid var(--line);
  }

  .head-meta {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
  }

  .table-head {
    display: grid;
    align-items: center;
    gap: 0 var(--space-3);
    height: 30px;
    padding: 0 var(--space-4);
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
    color: var(--faint);
    border-bottom: 1px solid var(--line);
  }

  .peer-cols {
    grid-template-columns: minmax(100px, 1.1fr) minmax(100px, 1.3fr) 74px;
  }

  .table-body {
    display: flex;
    flex-direction: column;
  }

  .table-row {
    position: relative;
    display: grid;
    align-items: center;
    gap: 0 var(--space-3);
    height: 40px;
    width: 100%;
    padding: 0 var(--space-4);
    text-align: left;
    font-size: var(--text-body);
    transition: background-color 140ms var(--ease-out-quint);
  }

  .table-row:hover {
    background: var(--hover);
  }

  .table-row.selected-neutral {
    background: var(--selected-neutral);
  }
  .table-row.selected-neutral::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--ink);
  }

  .cell-primary {
    font-weight: var(--weight-medium);
    color: var(--ink);
    min-width: 0;
  }

  .cell-muted {
    color: var(--muted);
    font-size: var(--text-sub);
    min-width: 0;
  }

  .cell-status {
    display: inline-flex;
    align-items: center;
    justify-content: flex-end;
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .right {
    text-align: right;
  }

  .truncate {
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  .empty-block {
    padding: var(--space-6) var(--space-4);
  }
  .empty-title {
    margin: 0;
    font-weight: var(--weight-medium);
    font-size: var(--text-body);
  }
  .empty-desc {
    margin: var(--space-1) 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .sub-section {
    padding: var(--space-4);
    border-top: 1px solid var(--line);
    margin-top: var(--space-2);
  }

  .sub-h2 {
    margin: 0 0 10px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink-2);
  }

  .pairing-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .pairing-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: var(--space-2) 10px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    font-size: var(--text-sub);
  }

  .insp-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .insp-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .insp-name {
    margin: 0;
    font-size: var(--text-title);
    line-height: var(--leading-title);
  }

  .tech-wrap {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .tech-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--muted);
    align-self: flex-start;
    transition: color 140ms var(--ease-out-quint);
  }

  .tech-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    transition: transform 200ms var(--ease-out-quart);
  }

  .chev.open {
    transform: rotate(180deg);
  }

  .empty-insp {
    color: var(--muted);
    font-size: var(--text-sub);
    justify-content: center;
    align-items: center;
  }

  /* Modal */
  .modal-backdrop {
    position: fixed;
    inset: 0;
    z-index: 60;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: var(--space-4);
    background: rgba(15, 18, 24, 0.42);
    backdrop-filter: blur(8px);
    animation: modal-fade 160ms var(--ease-out-quart) both;
  }

  .modal-card {
    width: 100%;
    max-width: 420px;
    border-radius: var(--radius-lg);
    background: var(--surface);
    box-shadow: var(--shadow-modal);
    overflow: hidden;
    animation: modal-enter 220ms var(--ease-out-quart) both;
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
    padding: var(--space-3) var(--space-4);
    border-bottom: 1px solid var(--line);
  }

  .modal-head h2 {
    margin: 0;
    font-size: var(--text-body);
    font-weight: var(--weight-title);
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
    margin: var(--space-3) var(--space-4) 0;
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
    padding: var(--space-4);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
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
    color: var(--bg);
    font-weight: var(--weight-medium);
  }

  .full-btn {
    width: 100%;
  }

  .qr-panel {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .qr-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .qr-frame {
    margin: 0 auto;
    padding: 10px;
    border-radius: var(--radius-md);
    background: #ffffff;
    box-shadow: 0 0 0 1px rgba(0, 0, 0, 0.08);
  }

  .qr-svg {
    display: block;
    width: 164px;
    height: 164px;
  }

  .code-readonly {
    resize: none;
    font-size: var(--text-meta);
  }

  .field-stack {
    display: flex;
    flex-direction: column;
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .ack-panel {
    padding: var(--space-3);
    border-radius: var(--radius-md);
    background: var(--ok-soft);
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    font-size: var(--text-sub);
  }
  .ack-panel p {
    margin: 0;
    color: var(--ink-2);
  }

  .loopback-opt {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    font-size: var(--text-sub);
    color: var(--muted);
  }

  .modal-err {
    padding: var(--space-2) 10px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: var(--text-sub);
  }
</style>
