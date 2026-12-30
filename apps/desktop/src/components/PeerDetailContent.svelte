<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import { formatPeerDisplayName } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type {
    AppLocale,
    PeerApprovalMode,
    PeerPolicy,
    StandardSurfaceKind,
    TrustCircle,
    TrustedPeer,
  } from "../types/a2a";

  interface Props {
    peer: TrustedPeer;
    locale: AppLocale;
    m: Messages;
    onUpdatePolicy?: (payload: {
      org_id: string;
      circle: TrustCircle;
      label?: string;
      policy?: PeerPolicy;
    }) => Promise<void>;
  }

  let { peer, locale, m, onUpdatePolicy }: Props = $props();

  const ALL_SURFACE_KINDS: StandardSurfaceKind[] = [
    "data",
    "controlled_agent",
    "transfer",
    "storage_drop",
    "compute",
  ];

  let showTech = $state(false);
  let circle = $state<TrustCircle>("self_device");
  let label = $state("");
  let allowedKinds = $state<StandardSurfaceKind[]>([]);
  let allowedIdsText = $state("");
  let approvalMode = $state<PeerApprovalMode>("always_ask");
  let expiresAt = $state("");
  let savingAcl = $state(false);

  $effect(() => {
    void peer.org_id;
    showTech = false;
    circle = peer.metadata?.circle ?? "self_device";
    label = peer.metadata?.label ?? "";
    allowedKinds = [...(peer.metadata?.policy?.allowed_surface_kinds ?? [])];
    allowedIdsText = (peer.metadata?.policy?.allowed_surface_ids ?? []).join(", ");
    approvalMode = peer.metadata?.policy?.approval_mode ?? "always_ask";
    expiresAt = peer.metadata?.policy?.expires_at ?? "";
  });

  let capsText = $derived.by(() => {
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
    return caps.join(locale === "en" ? ", " : "、") || "-";
  });

  function surfaceKindLabel(kind: StandardSurfaceKind): string {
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

  function toggleSurfaceKind(kind: StandardSurfaceKind) {
    if (allowedKinds.includes(kind)) {
      allowedKinds = allowedKinds.filter((k) => k !== kind);
    } else {
      allowedKinds = [...allowedKinds, kind];
    }
  }

  async function saveAcl() {
    if (!onUpdatePolicy || savingAcl) return;
    savingAcl = true;
    try {
      const ids = allowedIdsText
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      await onUpdatePolicy({
        org_id: peer.org_id,
        circle,
        label: label.trim() || undefined,
        policy:
          circle === "self_device"
            ? undefined
            : {
                allowed_surface_kinds: allowedKinds,
                allowed_surface_ids: ids,
                approval_mode: approvalMode,
                expires_at: expiresAt.trim() || undefined,
                label: label.trim() || undefined,
              },
      });
    } finally {
      savingAcl = false;
    }
  }
</script>

<div class="sheet-stack">
  <div class="sheet-status-row">
    <span class={["dot", peer.online === true ? "dot-ok" : "dot-muted"]}></span>
    <span>
      {peer.online === true
        ? m.devicesStateOnline
        : peer.online === false
          ? m.devicesStateOffline
          : m.devicesStateTrusted}
    </span>
    <span class="circle-pill">
      {circle === "self_device"
        ? m.circleSelfDevice
        : circle === "friend"
          ? m.circleFriend
          : m.circleGuest}
    </span>
  </div>

  <h3 class="ts-title sheet-main-name">{formatPeerDisplayName(peer, locale)}</h3>

  <dl class="facts-grid">
    <dt>{m.devicesAuthorizedCaps}</dt>
    <dd>{capsText}</dd>
    <dt>{m.deviceFieldId}</dt>
    <dd class="mono">{peer.org_id.replace(/^org:/, "")}</dd>
  </dl>

  {#if onUpdatePolicy}
    <div class="acl-editor" data-testid="peer-acl-editor">
      <div class="acl-title">{m.peerAclTitle}</div>

      <label class="field-col">
        <span>{m.peerAclCircleLabel}</span>
        <select bind:value={circle} class="field" aria-label={m.peerAclCircleLabel}>
          <option value="self_device">{m.circleSelfDevice}</option>
          <option value="friend">{m.circleFriend}</option>
          <option value="guest">{m.circleGuest}</option>
        </select>
      </label>

      <label class="field-col">
        <span>{m.peerAclRemarkLabel}</span>
        <input bind:value={label} placeholder={m.pairFriendLabelPlaceholder} class="field" />
      </label>

      {#if circle !== "self_device"}
        <div class="field-col">
          <span>{m.peerAclSurfacesLabel}</span>
          <div class="surface-checks">
            {#each ALL_SURFACE_KINDS as kind (kind)}
              <label class="check-chip">
                <input
                  type="checkbox"
                  checked={allowedKinds.includes(kind)}
                  onchange={() => toggleSurfaceKind(kind)}
                />
                <span>{surfaceKindLabel(kind)}</span>
              </label>
            {/each}
          </div>
        </div>

        <label class="field-col">
          <span>{m.peerAclIdsLabel}</span>
          <input
            bind:value={allowedIdsText}
            placeholder="docs, web-reader, transfer, storage_drop"
            class="field mono"
          />
        </label>

        <label class="field-col">
          <span>{m.peerAclApprovalLabel}</span>
          <select bind:value={approvalMode} class="field" aria-label={m.peerAclApprovalLabel}>
            <option value="always_ask">{m.peerAclApprovalAlwaysAsk}</option>
            <option value="auto_read_only">{m.peerAclApprovalAutoReadOnly}</option>
            <option value="bounded_budget">{m.peerAclApprovalBoundedBudget}</option>
          </select>
        </label>

        <label class="field-col">
          <span>{m.peerAclExpiresLabel}</span>
          <input
            bind:value={expiresAt}
            placeholder="2026-12-31T23:59:59Z"
            class="field mono"
          />
        </label>
      {/if}

      <button
        type="button"
        class="btn btn-primary btn-sm"
        disabled={savingAcl}
        data-testid="peer-acl-save-btn"
        onclick={() => void saveAcl()}
      >
        {m.peerAclSaveBtn}
      </button>
    </div>
  {/if}

  <div class="tech-wrap">
    <button
      type="button"
      class="tech-toggle"
      aria-expanded={showTech}
      onclick={() => (showTech = !showTech)}
    >
      <span>{m.devicesTechIds}</span>
      <span class={["chev", showTech && "open"]}>
        <Icon name="chevron" size={13} />
      </span>
    </button>

    <Collapsible open={showTech}>
      <pre class="code-block" data-selectable="true">{`org_id:      ${peer.org_id}
instance_id: ${peer.instance_id || "-"}
harness_id:  ${peer.harness_id || "a2a-node"}
org_key_id:  ${peer.org_key_id || "-"}
fingerprint: ${peer.key_fingerprint || "-"}`}</pre>
    </Collapsible>
  </div>
</div>

<style>
  .sheet-stack {
    display: flex;
    flex-direction: column;
    gap: var(--space-4);
  }

  .sheet-status-row {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .circle-pill {
    padding: 2px 8px;
    border-radius: 999px;
    background: var(--rail);
    font-size: var(--text-meta);
    color: var(--ink);
  }

  .sheet-main-name {
    margin: 0;
    font-size: var(--text-title);
    color: var(--ink);
  }

  .acl-editor {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .acl-title {
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .surface-checks {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }

  .check-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 4px 8px;
    border-radius: var(--radius-sm);
    background: var(--surface);
    box-shadow: inset 0 0 0 1px var(--line);
    font-size: var(--text-meta);
    color: var(--ink-2);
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
    line-height: 1;
    color: var(--muted);
    align-self: flex-start;
    transition: color 140ms var(--ease-out-quint);
  }

  .tech-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    align-items: center;
    transition: transform 200ms var(--ease-out-quart);
  }

  .chev.open {
    transform: rotate(180deg);
  }
</style>
