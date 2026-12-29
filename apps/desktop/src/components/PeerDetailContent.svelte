<script lang="ts">
  import Collapsible from "./Collapsible.svelte";
  import Icon from "./Icon.svelte";
  import { formatPeerDisplayName } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, TrustedPeer } from "../types/a2a";

  interface Props {
    peer: TrustedPeer;
    locale: AppLocale;
    m: Messages;
  }

  let { peer, locale, m }: Props = $props();

  let showTech = $state(false);

  $effect(() => {
    void peer.org_id;
    showTech = false;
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
  </div>

  <h3 class="ts-title sheet-main-name">{formatPeerDisplayName(peer, locale)}</h3>

  <dl class="facts-grid">
    <dt>{m.devicesAuthorizedCaps}</dt>
    <dd>{capsText}</dd>
    <dt>{m.deviceFieldId}</dt>
    <dd class="mono">{peer.org_id.replace(/^org:/, "")}</dd>
  </dl>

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
    gap: 6px;
    font-size: var(--text-sub);
    color: var(--ink-2);
  }

  .sheet-main-name {
    margin: 0;
    font-size: var(--text-title);
    color: var(--ink);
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
