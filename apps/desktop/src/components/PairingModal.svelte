<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import ParticleGlobe from "./ParticleGlobe.svelte";
  import { registerEscapeHandler } from "../lib/escape";
  import { formatClockTime, formatRelayHost } from "../lib/humanize";
  import {
    extractPairingFromPngBytes,
    formatShortCodeDisplay,
    renderPairingCardPng,
  } from "../lib/pairingCard";
  import { portal } from "../lib/portal";
  import type { Messages } from "../lib/i18n";
  import type {
    PairingConfirmResponse,
    PairingLookupResponse,
    PairingPeerPreview,
    PairingPollResponse,
    PairingRespondResponse,
    PairingStartResponse,
    PeerApprovalMode,
    PeerPolicy,
    StandardSurfaceKind,
    TrustCircle,
  } from "../types/a2a";

  interface Props {
    open: boolean;
    initialCircle?: TrustCircle;
    m: Messages;
    localOrgId?: string;
    localFingerprint?: string;
    relayUrl?: string;
    onClose: () => void;
    onCreatePairing?: (
      ttl: string,
      allowLoopback: boolean,
      scoped?: {
        circle?: TrustCircle;
        label?: string;
        policy?: PeerPolicy;
      },
    ) => Promise<{ pairing_id: string; code: string; expires_at: string }>;
    onStartPairing?: (ttl: string, allowLoopback: boolean) => Promise<PairingStartResponse>;
    onPollPairing?: (pairingId: string) => Promise<PairingPollResponse>;
    onConfirmPairing?: (pairingId: string) => Promise<PairingConfirmResponse>;
    onLookupPairing?: (
      shortCode: string,
      allowLoopback: boolean,
    ) => Promise<PairingLookupResponse>;
    onRespondPairing?: (pairingId: string) => Promise<PairingRespondResponse>;
    onAcceptPairing: (
      code: string,
      allowLoopback: boolean,
    ) => Promise<{ peer_org_id: string; kind: string; ack_code?: string }>;
  }

  let {
    open,
    initialCircle = "self_device",
    m,
    localOrgId = "local-node",
    localFingerprint = "",
    relayUrl = "",
    onClose,
    onCreatePairing,
    onStartPairing,
    onPollPairing,
    onConfirmPairing,
    onLookupPairing,
    onRespondPairing,
    onAcceptPairing,
  }: Props = $props();

  const SURFACE_OPTIONS: StandardSurfaceKind[] = [
    "data",
    "controlled_agent",
    "transfer",
    "storage_drop",
    "compute",
  ];

  let modalTab = $state<"create" | "accept">("create");
  let ttl = $state("5m");
  let inviteCircle = $state<TrustCircle>("self_device");
  let friendLabel = $state("");
  let allowedKinds = $state<StandardSurfaceKind[]>(["data"]);
  let allowedIdsText = $state("data");
  let approvalMode = $state<PeerApprovalMode>("always_ask");
  let allowLoopback = $state(false);

  // Initiator state
  let startResult = $state<PairingStartResponse | null>(null);
  let initiatorPeerPreview = $state<PairingPeerPreview | null>(null);
  let initiatorSas = $state<string | null>(null);
  let initiatorDonePeer = $state<string | null>(null);
  let showRawCreate = $state(false);

  // Responder state
  let shortCodeInput = $state("");
  let lookupResult = $state<PairingLookupResponse | null>(null);
  let respondResult = $state<PairingRespondResponse | null>(null);
  let showRawAccept = $state(false);
  let acceptInput = $state("");
  let acceptResult = $state<{ peer_org_id: string; kind: string; ack_code?: string } | null>(null);
  let dragOver = $state(false);

  let copiedKey = $state<string | null>(null);
  let modalBusy = $state(false);
  let modalError = $state<string | null>(null);
  let fileInputEl = $state<HTMLInputElement | undefined>();

  let globeSeed = $derived(
    startResult?.local_fingerprint || localFingerprint || startResult?.org_id || localOrgId,
  );
  let displayRelayHost = $derived(
    formatRelayHost(startResult?.endpoints?.relay_url || relayUrl || undefined),
  );
  let shortFingerprint = $derived.by(() => {
    const raw = (startResult?.local_fingerprint || localFingerprint || "")
      .replace(/^sha256:/i, "")
      .trim();
    return raw ? raw.slice(0, 12).toUpperCase() : "";
  });

  $effect(() => {
    if (!open) {
      modalError = null;
      copiedKey = null;
      dragOver = false;
      return;
    }
    inviteCircle = initialCircle;
    return registerEscapeHandler(60, onClose);
  });

  function surfaceLabel(kind: StandardSurfaceKind): string {
    switch (kind) {
      case "data":
        return m.surfaceKindData;
      case "controlled_agent":
        return m.surfaceKindControlledAgent;
      case "transfer":
        return m.surfaceKindTransfer;
      case "storage_drop":
        return m.surfaceKindStorageDrop;
      case "compute":
        return m.surfaceKindCompute;
    }
  }

  function toggleInviteKind(kind: StandardSurfaceKind) {
    allowedKinds = allowedKinds.includes(kind)
      ? allowedKinds.filter((k) => k !== kind)
      : [...allowedKinds, kind];
  }

  // Poll relay mailbox while initiator is waiting for peer response.
  // Uses a gentle 3.5s cadence with exponential backoff on errors and stops
  // immediately once expired/completed to stay well within relay rate limits.
  $effect(() => {
    if (
      !open ||
      modalTab !== "create" ||
      !onPollPairing ||
      !startResult ||
      startResult.mode !== "relay_one_step" ||
      initiatorPeerPreview ||
      initiatorDonePeer
    ) {
      return;
    }
    const activePairingId = startResult.pairing_id;
    const BASE_POLL_MS = 3500;
    const MAX_POLL_MS = 15000;
    let cancelled = false;
    let consecutiveErrors = 0;
    let timerId: number | null = null;

    const scheduleNext = (delayMs: number) => {
      if (cancelled) return;
      timerId = window.setTimeout(() => {
        void pollOnce();
      }, delayMs);
    };

    const pollOnce = async () => {
      try {
        const res = await onPollPairing(activePairingId);
        if (cancelled) return;
        consecutiveErrors = 0;
        if (res.status === "awaiting_confirm" && res.peer) {
          initiatorPeerPreview = res.peer;
          initiatorSas = res.sas || res.peer.sas;
          return;
        }
        if (res.status === "completed") {
          initiatorDonePeer = initiatorPeerPreview?.peer_org_id || "peer";
          return;
        }
        if (res.status === "expired") {
          modalError = m.pairStatusExpired;
          return;
        }
        scheduleNext(BASE_POLL_MS);
      } catch (err) {
        if (cancelled) return;
        consecutiveErrors += 1;
        const message = err instanceof Error ? err.message : "";
        if (message.includes("PAIRING_RATE_LIMITED") || consecutiveErrors >= 3) {
          modalError = message || "Pairing status poll failed";
        }
        const backoffMs = Math.min(
          MAX_POLL_MS,
          BASE_POLL_MS * 2 ** Math.min(consecutiveErrors, 3),
        );
        scheduleNext(backoffMs);
      }
    };

    scheduleNext(BASE_POLL_MS);
    return () => {
      cancelled = true;
      if (timerId !== null) {
        window.clearTimeout(timerId);
      }
    };
  });

  function setCopiedFeedback(key: string) {
    copiedKey = key;
    window.setTimeout(() => {
      if (copiedKey === key) copiedKey = null;
    }, 1800);
  }

  async function copyText(text: string, key: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedFeedback(key);
    } catch {
      modalError = m.toastClipboardError;
    }
  }

  async function handleGenerate() {
    modalBusy = true;
    modalError = null;
    initiatorPeerPreview = null;
    initiatorSas = null;
    initiatorDonePeer = null;
    try {
      if (inviteCircle === "self_device" && onStartPairing) {
        startResult = await onStartPairing(ttl, allowLoopback);
      } else if (onCreatePairing) {
        const scoped =
          inviteCircle === "self_device"
            ? undefined
            : {
                circle: inviteCircle,
                label: friendLabel.trim() || undefined,
                policy: {
                  allowed_surface_kinds: allowedKinds,
                  allowed_surface_ids: allowedIdsText
                    .split(",")
                    .map((s) => s.trim())
                    .filter(Boolean),
                  approval_mode: approvalMode,
                  label: friendLabel.trim() || undefined,
                },
              };
        const legacy = await onCreatePairing(ttl, allowLoopback, scoped);
        startResult = {
          mode: "offline_only",
          pairing_id: legacy.pairing_id,
          code: legacy.code,
          issued_at: new Date().toISOString(),
          expires_at: legacy.expires_at,
          ttl_seconds: 300,
          org_id: localOrgId,
          local_fingerprint: localFingerprint,
        };
      }
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function buildCardPng(): Promise<Uint8Array> {
    if (!startResult) throw new Error("No active pairing offer");
    const theme =
      typeof document !== "undefined" && document.documentElement.dataset.theme === "dark"
        ? "dark"
        : "light";
    return renderPairingCardPng({
      seed: globeSeed,
      orgId: startResult.org_id || localOrgId,
      relayHost: displayRelayHost !== "-" ? displayRelayHost : undefined,
      shortCode: startResult.short_code,
      fingerprintShort: shortFingerprint || undefined,
      expiresText: `${m.pairValidUntil} ${formatClockTime(startResult.expires_at)}`,
      theme,
      payload: {
        v: 1,
        code: startResult.code,
        short_code: startResult.short_code,
        relay_url: startResult.endpoints?.relay_url || relayUrl || undefined,
        org_id: startResult.org_id || localOrgId,
        expires_at: startResult.expires_at,
      },
    });
  }

  async function handleSaveImage() {
    if (!startResult) return;
    modalError = null;
    try {
      const pngBytes = await buildCardPng();
      const blob = new Blob([new Uint8Array(pngBytes)], { type: "image/png" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `a2a-pair-${startResult.short_code || startResult.pairing_id}.png`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      setCopiedFeedback("save-img");
    } catch {
      modalError = m.pairImageExportError;
    }
  }

  async function handleCopyImage() {
    if (!startResult) return;
    modalError = null;
    try {
      const pngBytes = await buildCardPng();
      const blob = new Blob([new Uint8Array(pngBytes)], { type: "image/png" });
      if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
        await navigator.clipboard.write([new ClipboardItem({ "image/png": blob })]);
        setCopiedFeedback("copy-img");
        return;
      }
      modalError = m.toastClipboardError;
    } catch {
      modalError = m.pairImageExportError;
    }
  }

  async function handleInitiatorConfirm() {
    if (!startResult || !onConfirmPairing) return;
    modalBusy = true;
    modalError = null;
    try {
      const confirmed = await onConfirmPairing(startResult.pairing_id);
      initiatorDonePeer = confirmed.peer_org_id;
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function handleLookupCode(codeOverride?: string) {
    const raw = (codeOverride ?? shortCodeInput).trim();
    if (!raw || !onLookupPairing) return;
    modalBusy = true;
    modalError = null;
    lookupResult = null;
    respondResult = null;
    acceptResult = null;
    try {
      lookupResult = await onLookupPairing(raw, allowLoopback);
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function handleResponderConfirm() {
    if (!lookupResult || !onRespondPairing) return;
    modalBusy = true;
    modalError = null;
    try {
      respondResult = await onRespondPairing(lookupResult.pairing_id);
      lookupResult = null;
      shortCodeInput = "";
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function handleAcceptRaw(codeOverride?: string) {
    const trimmed = (codeOverride ?? acceptInput).trim();
    if (!trimmed) return;
    modalBusy = true;
    modalError = null;
    lookupResult = null;
    respondResult = null;
    try {
      acceptResult = await onAcceptPairing(trimmed, allowLoopback);
      if (!codeOverride) acceptInput = "";
    } catch (err) {
      modalError = err instanceof Error ? err.message : "Failed";
    } finally {
      modalBusy = false;
    }
  }

  async function processPngFile(file: File | Blob) {
    modalBusy = true;
    modalError = null;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const decoded = await extractPairingFromPngBytes(bytes);
      if (!decoded) {
        modalError = m.pairImageInvalid;
        return;
      }
      if (decoded.short_code && onLookupPairing) {
        shortCodeInput = formatShortCodeDisplay(decoded.short_code);
        try {
          lookupResult = await onLookupPairing(decoded.short_code, allowLoopback);
          respondResult = null;
          acceptResult = null;
          return;
        } catch (err) {
          if (!decoded.code) {
            modalError = err instanceof Error ? err.message : "Failed";
            return;
          }
          // Smooth fallback to embedded offline signed pairing offer.
        }
      }
      if (decoded.code) {
        acceptResult = await onAcceptPairing(decoded.code, allowLoopback);
      } else {
        modalError = m.pairImageInvalid;
      }
    } catch (err) {
      modalError = err instanceof Error ? err.message : m.pairImageInvalid;
    } finally {
      modalBusy = false;
    }
  }

  function handlePaste(e: ClipboardEvent) {
    if (!open || modalTab !== "accept") return;
    const items = e.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const blob = item.getAsFile();
        if (blob) {
          e.preventDefault();
          void processPngFile(blob);
          return;
        }
      }
    }
  }

  function handleDrop(e: DragEvent) {
    e.preventDefault();
    dragOver = false;
    const file = e.dataTransfer?.files?.[0];
    if (file) {
      void processPngFile(file);
    }
  }

  function handleFileChange(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (file) {
      void processPngFile(file);
    }
    input.value = "";
  }
</script>

<svelte:window onpaste={handlePaste} />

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
          <div class="globe-hero">
            <ParticleGlobe seed={globeSeed} size={164} label={m.pairGlobeLabel} />
            <div class="globe-meta">
              <span class="globe-org">{startResult?.org_id || localOrgId}</span>
              {#if displayRelayHost !== "-"}
                <span class="globe-relay mono">{displayRelayHost}</span>
              {/if}
            </div>
          </div>

          <div class="ttl-row">
            <span class="ttl-label">{m.pairCircleLabel}</span>
            <div class="ttl-group">
              <button
                type="button"
                class={["ttl-opt", inviteCircle === "self_device" && "active"]}
                onclick={() => (inviteCircle = "self_device")}
              >
                {m.circleSelfDevice}
              </button>
              <button
                type="button"
                class={["ttl-opt", inviteCircle === "friend" && "active"]}
                onclick={() => (inviteCircle = "friend")}
              >
                {m.circleFriend}
              </button>
            </div>
          </div>

          {#if inviteCircle === "friend"}
            <div class="scoped-box" data-testid="scoped-invite-wizard">
              <input
                bind:value={friendLabel}
                placeholder={m.pairFriendLabelPlaceholder}
                class="field"
              />
              <div class="scoped-checks">
                {#each SURFACE_OPTIONS as kind (kind)}
                  <label class="scoped-chip">
                    <input
                      type="checkbox"
                      checked={allowedKinds.includes(kind)}
                      onchange={() => toggleInviteKind(kind)}
                    />
                    <span>{surfaceLabel(kind)}</span>
                  </label>
                {/each}
              </div>
              <input
                bind:value={allowedIdsText}
                placeholder={m.peerAclIdsLabel}
                class="field mono"
              />
              <select bind:value={approvalMode} class="field" aria-label={m.peerAclApprovalLabel}>
                <option value="always_ask">{m.peerAclApprovalAlwaysAsk}</option>
                <option value="auto_read_only">{m.peerAclApprovalAutoReadOnly}</option>
                <option value="bounded_budget">{m.peerAclApprovalBoundedBudget}</option>
              </select>
            </div>
          {/if}

          <div class="ttl-row">
            <span class="ttl-label">{m.pairTtlLabel}</span>
            <div class="ttl-group">
              {#each ["5m", "15m"] as opt}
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
            <Icon name="globe" size={14} />
            <span>{startResult ? m.pairRegenerateBtn : m.pairGenerateBtn}</span>
          </button>

          {#if startResult}
            <div class="offer-panel">
              {#if startResult.short_code}
                <div class="short-code-box">
                  <span class="short-code-label">{m.pairShortCodeLabel}</span>
                  <div class="short-code-value nums mono" data-selectable="true">
                    {startResult.formatted_short_code || formatShortCodeDisplay(startResult.short_code)}
                  </div>
                  <span class="expiry-note nums">
                    {m.pairValidUntil} {formatClockTime(startResult.expires_at)}
                  </span>
                </div>
              {:else}
                <p class="fallback-note">{m.pairOfflineFallbackNotice}</p>
                <span class="expiry-note nums">
                  {m.pairValidUntil} {formatClockTime(startResult.expires_at)}
                </span>
              {/if}

              <div class="card-actions">
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  onclick={() => void handleSaveImage()}
                >
                  <Icon name={copiedKey === "save-img" ? "check" : "download"} size={13} />
                  <span>{copiedKey === "save-img" ? m.pairImageSaved : m.pairSaveImageBtn}</span>
                </button>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  onclick={() => void handleCopyImage()}
                >
                  <Icon name={copiedKey === "copy-img" ? "check" : "image"} size={13} />
                  <span>{copiedKey === "copy-img" ? m.pairImageCopied : m.pairCopyImageBtn}</span>
                </button>
                {#if startResult.short_code}
                  <button
                    type="button"
                    class="btn btn-sm btn-secondary"
                    onclick={() => void copyText(startResult!.short_code!, "short-code")}
                  >
                    <Icon name={copiedKey === "short-code" ? "check" : "copy"} size={13} />
                    <span>{copiedKey === "short-code" ? m.pairCopied : m.pairCopyShortCodeBtn}</span>
                  </button>
                {/if}
              </div>

              {#if initiatorDonePeer}
                <div class="status-banner ok">
                  <strong>{m.pairBidirectionalDone}: {initiatorDonePeer}</strong>
                </div>
              {:else if initiatorPeerPreview}
                <div class="sas-confirm-card">
                  <div class="sas-peer-head">
                    <strong>{initiatorPeerPreview.peer_org_id}</strong>
                    <span class="sas-sub mono">{initiatorPeerPreview.peer_principal_id}</span>
                  </div>
                  <div class="sas-block">
                    <span class="sas-label">{m.pairSasLabel}</span>
                    <code class="sas-code mono nums">{initiatorSas || initiatorPeerPreview.sas}</code>
                  </div>
                  <button
                    type="button"
                    class="ts-button full-btn"
                    disabled={modalBusy}
                    onclick={() => void handleInitiatorConfirm()}
                  >
                    <Icon name="check" size={14} />
                    <span>{m.pairConfirmTrustBtn}</span>
                  </button>
                </div>
              {:else if startResult.mode === "relay_one_step"}
                <div class="waiting-row">
                  <span class="dot dot-ok"></span>
                  <span>{m.pairWaitingPeer}</span>
                </div>
              {/if}

              <button
                type="button"
                class="raw-toggle"
                aria-expanded={showRawCreate}
                onclick={() => (showRawCreate = !showRawCreate)}
              >
                <span>{m.pairAdvancedRawToggle}</span>
                <span class={["chev", showRawCreate && "open"]}>
                  <Icon name="chevron" size={12} />
                </span>
              </button>

              <Collapsible open={showRawCreate}>
                <div class="raw-box">
                  <textarea readonly rows="2" value={startResult.code} class="field mono code-readonly"></textarea>
                  <button
                    type="button"
                    class="btn btn-sm btn-secondary"
                    onclick={() => void copyText(startResult!.code, "offer")}
                  >
                    <Icon name={copiedKey === "offer" ? "check" : "copy"} size={13} />
                    <span>{copiedKey === "offer" ? m.pairCopied : m.pairCopyCode}</span>
                  </button>
                </div>
              </Collapsible>
            </div>
          {/if}
        {:else}
          <form
            class="short-input-form"
            onsubmit={(e) => {
              e.preventDefault();
              void handleLookupCode();
            }}
          >
            <label class="field-col">
              <span>{m.pairShortInputLabel}</span>
              <div class="short-input-row">
                <input
                  type="text"
                  inputmode="numeric"
                  autocomplete="off"
                  spellcheck="false"
                  bind:value={shortCodeInput}
                  placeholder={m.pairShortInputPlaceholder}
                  class="field mono nums short-input-box"
                  disabled={modalBusy}
                />
                <button
                  type="submit"
                  class="ts-button lookup-btn"
                  disabled={modalBusy || !shortCodeInput.trim()}
                >
                  {m.pairLookupBtn}
                </button>
              </div>
            </label>
          </form>

          <!-- Drag & drop / Ctrl+V paste / file picker PNG recognition zone -->
          <div
            class={["dropzone", dragOver && "drag-over"]}
            role="region"
            aria-label={m.pairDropzoneHint}
            ondragover={(e) => {
              e.preventDefault();
              dragOver = true;
            }}
            ondragleave={() => (dragOver = false)}
            ondrop={handleDrop}
          >
            <Icon name="image" size={18} />
            <p class="dropzone-hint">{m.pairDropzoneHint}</p>
            <input
              bind:this={fileInputEl}
              type="file"
              accept="image/png"
              class="sr-only"
              onchange={handleFileChange}
            />
            <button
              type="button"
              class="btn btn-sm btn-secondary"
              disabled={modalBusy}
              onclick={() => fileInputEl?.click()}
            >
              {m.pairChooseImageBtn}
            </button>
          </div>

          {#if lookupResult}
            <div class="sas-confirm-card">
              <div class="sas-peer-head">
                <strong>{lookupResult.peer.peer_org_id}</strong>
                <span class="sas-sub mono">{lookupResult.peer.peer_principal_id}</span>
              </div>
              <div class="sas-block">
                <span class="sas-label">{m.pairSasLabel}</span>
                <code class="sas-code mono nums">{lookupResult.sas}</code>
              </div>
              <button
                type="button"
                class="ts-button full-btn"
                disabled={modalBusy}
                onclick={() => void handleResponderConfirm()}
              >
                <Icon name="check" size={14} />
                <span>{m.pairConfirmTrustBtn}</span>
              </button>
            </div>
          {/if}

          {#if respondResult}
            <div class="ack-panel">
              <strong>{m.pairTrustedSuccess}: {respondResult.peer_org_id}</strong>
              {#if respondResult.sas}
                <div class="sas-block compact">
                  <span class="sas-label">{m.pairSasLabel}</span>
                  <code class="sas-code mono nums">{respondResult.sas}</code>
                </div>
              {/if}
              {#if respondResult.ack_uploaded}
                <p>{m.pairResponderDoneHint}</p>
              {:else if respondResult.ack_code}
                <p>{m.pairAckHint}</p>
                <button
                  type="button"
                  class="btn btn-sm btn-secondary"
                  onclick={() => void copyText(respondResult!.ack_code!, "ack")}
                >
                  <Icon name={copiedKey === "ack" ? "check" : "copy"} size={13} />
                  <span>{copiedKey === "ack" ? m.pairCopied : m.pairCopyAck}</span>
                </button>
              {/if}
            </div>
          {/if}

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

          <button
            type="button"
            class="raw-toggle"
            aria-expanded={showRawAccept}
            onclick={() => (showRawAccept = !showRawAccept)}
          >
            <span>{m.pairAdvancedRawToggle}</span>
            <span class={["chev", showRawAccept && "open"]}>
              <Icon name="chevron" size={12} />
            </span>
          </button>

          <Collapsible open={showRawAccept}>
            <div class="raw-box">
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
                class="btn btn-secondary full-btn"
                disabled={modalBusy}
                onclick={() => void handleAcceptRaw()}
              >
                {m.pairAcceptBtn}
              </button>
            </div>
          </Collapsible>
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
    max-width: 452px;
    max-height: calc(100vh - 32px);
    display: flex;
    flex-direction: column;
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
    flex: none;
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
    flex: none;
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
    overflow-y: auto;
  }

  .globe-hero {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    padding: 4px 0 2px;
  }

  .globe-meta {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 2px;
  }

  .globe-org {
    font-size: var(--text-body);
    font-weight: var(--weight-title);
    color: var(--ink);
  }

  .globe-relay {
    font-size: var(--text-meta);
    color: var(--muted);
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

  .offer-panel {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .short-code-box {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 4px;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .short-code-label {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .short-code-value {
    font-size: 28px;
    font-weight: 700;
    letter-spacing: 0.08em;
    color: var(--ink);
    line-height: 1.2;
  }

  .expiry-note {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .fallback-note {
    margin: 0;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .card-actions {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .card-actions > .btn {
    flex: 1 1 auto;
    justify-content: center;
  }

  .waiting-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-sub);
    color: var(--ink-2);
    padding: 6px 8px;
    border-radius: var(--radius-sm);
    background: var(--surface);
  }

  .sas-confirm-card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .sas-peer-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 8px;
  }

  .sas-sub {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .sas-block {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 10px;
    border-radius: var(--radius-sm);
    background: var(--rail);
  }

  .sas-block.compact {
    background: rgba(255, 255, 255, 0.5);
  }

  .sas-label {
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .sas-code {
    font-size: 15px;
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--ink);
  }

  .status-banner.ok {
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--ok-soft);
    color: var(--ok);
    font-size: var(--text-sub);
  }

  .short-input-form {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .short-input-row {
    display: flex;
    gap: 8px;
    align-items: stretch;
  }

  .short-input-box {
    flex: 1;
    min-width: 0;
    font-size: 18px;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-align: center;
    height: 42px;
  }

  .lookup-btn {
    flex: none;
    padding: 0 16px;
  }

  .dropzone {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 8px;
    padding: 16px 14px;
    border-radius: var(--radius-md);
    border: 1.5px dashed var(--line);
    background: var(--surface-subtle);
    color: var(--muted);
    text-align: center;
    transition: border-color 140ms var(--ease-out-quint), background-color 140ms var(--ease-out-quint);
  }

  .dropzone.drag-over {
    border-color: var(--ink);
    background: var(--hover);
    color: var(--ink);
  }

  .dropzone-hint {
    margin: 0;
    font-size: var(--text-sub);
    line-height: 1.4;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .raw-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: var(--text-meta);
    color: var(--muted);
    align-self: flex-start;
  }

  .raw-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    transition: transform 180ms var(--ease-out-quart);
  }

  .chev.open {
    transform: rotate(180deg);
  }

  .raw-box {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-top: 4px;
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

  .scoped-box {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .scoped-checks {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .scoped-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 7px;
    border-radius: var(--radius-sm);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
    font-size: var(--text-meta);
    color: var(--ink-2);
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
