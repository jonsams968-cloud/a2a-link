<script lang="ts">
  import { onDestroy } from "svelte";
  import Collapsible from "./Collapsible.svelte";
  import DetailSheet from "./DetailSheet.svelte";
  import Icon from "./Icon.svelte";
  import RelayModeSelector from "./RelayModeSelector.svelte";
  import { DEFAULT_LOCAL_RELAY_URL, inferRelayMode } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type {
    AppLocale,
    AppTheme,
    BootstrapStatus,
    ControlApiDiscovery,
    NodeStatusResponse,
    StartupMode,
  } from "../types/a2a";

  interface Props {
    open: boolean;
    status: NodeStatusResponse;
    theme: AppTheme;
    locale: AppLocale;
    nodeUrl?: string;
    discovery?: ControlApiDiscovery;
    bootstrap?: BootstrapStatus | null;
    autostart: boolean;
    minimizeToTray: boolean;
    m: Messages;
    onClose: () => void;
    onProbeLocal: () => Promise<boolean>;
    onConnectManual: (url: string, token: string) => Promise<void>;
    onStopManagedNode?: () => Promise<void>;
    onUnlockOrRestartNode?: (
      passphrase: string,
      relayUrl?: string,
      allowLoopback?: boolean,
      relayMode?: StartupMode,
    ) => Promise<void>;
    onCopyText?: (text: string) => Promise<boolean>;
    onSetTheme: (theme: AppTheme) => void;
    onSetLocale: (locale: AppLocale) => void;
    onToggleMinimizeToTray: (next: boolean) => Promise<void>;
    onToggleAutostart: (next: boolean) => Promise<void>;
  }

  let {
    open,
    status,
    theme,
    locale,
    nodeUrl,
    discovery,
    bootstrap = null,
    autostart,
    minimizeToTray,
    m,
    onClose,
    onProbeLocal,
    onConnectManual,
    onStopManagedNode,
    onUnlockOrRestartNode,
    onCopyText,
    onSetTheme,
    onSetLocale,
    onToggleMinimizeToTray,
    onToggleAutostart,
  }: Props = $props();

  let manualUrl = $state("http://127.0.0.1:41234");
  let manualToken = $state("");
  let connecting = $state(false);
  let connectError = $state<string | null>(null);
  let showAdvancedConnect = $state(false);
  let showDiagnostics = $state(false);

  let selectedRelayMode = $state<StartupMode>("local_quickstart");
  let crossRelayUrl = $state("");
  let crossAllowLoopback = $state(false);
  let relayStateSynced = $state(false);

  let restartPassphrase = $state("");
  let restarting = $state(false);
  let restartError = $state<string | null>(null);
  let mcpFormat = $state<"json" | "toml">("json");
  let mcpCopied = $state(false);

  let activeRelayUrl = $derived(
    status.relay.relay_url || bootstrap?.configured_relay_url || DEFAULT_LOCAL_RELAY_URL,
  );
  let activeRelayMode = $derived(
    inferRelayMode(
      activeRelayUrl,
      Boolean(bootstrap?.managed_relay_running),
      bootstrap?.configured_relay_mode,
    ),
  );

  $effect(() => {
    if (nodeUrl) manualUrl = nodeUrl;
  });

  $effect(() => {
    if (!relayStateSynced) {
      relayStateSynced = true;
      selectedRelayMode = activeRelayMode;
      if (activeRelayMode === "cross_device" && activeRelayUrl) {
        crossRelayUrl = activeRelayUrl;
        crossAllowLoopback = Boolean(bootstrap?.allow_insecure_loopback);
      }
    }
  });

  onDestroy(() => {
    restartPassphrase = "";
    manualToken = "";
  });

  async function handleRestartApply(e: SubmitEvent) {
    e.preventDefault();
    if (!onUnlockOrRestartNode) return;
    restartError = null;

    let targetRelayUrl: string;
    let targetAllowLoopback: boolean;
    if (selectedRelayMode === "local_quickstart") {
      targetRelayUrl = DEFAULT_LOCAL_RELAY_URL;
      targetAllowLoopback = true;
    } else {
      if (!crossRelayUrl.trim()) {
        restartError = m.onboardErrRelayRequired;
        return;
      }
      targetRelayUrl = crossRelayUrl.trim();
      targetAllowLoopback = crossAllowLoopback;
    }

    restarting = true;
    try {
      await onUnlockOrRestartNode(
        restartPassphrase,
        targetRelayUrl,
        targetAllowLoopback,
        selectedRelayMode,
      );
      restartPassphrase = "";
      relayStateSynced = false;
    } catch (err) {
      restartError = err instanceof Error ? err.message : String(err);
    } finally {
      restarting = false;
    }
  }

  async function handleCopyMcp() {
    if (!bootstrap || !onCopyText) return;
    const snippet =
      mcpFormat === "toml"
        ? bootstrap.mcp_config_toml || bootstrap.mcp_config_json
        : bootstrap.mcp_config_json;
    if (!snippet) return;
    const ok = await onCopyText(snippet);
    if (ok) {
      mcpCopied = true;
      window.setTimeout(() => {
        mcpCopied = false;
      }, 2200);
    }
  }

  async function handleConnect(e: SubmitEvent) {
    e.preventDefault();
    connectError = null;
    connecting = true;
    try {
      await onConnectManual(manualUrl, manualToken);
      manualToken = "";
    } catch (err) {
      connectError = err instanceof Error ? err.message : "Failed";
    } finally {
      connecting = false;
    }
  }
</script>

<DetailSheet
  {open}
  title={m.settingsHeading}
  closeLabel={m.sheetClose}
  {onClose}
>
  <!-- Top: Quick Appearance & Language controls -->
  <div class="sheet-section first">
    <h3 class="sec-title">{m.settingsAppearanceSection}</h3>

    <div class="setting-row">
      <span class="row-title">{m.settingsThemeRow}</span>
      <div class="seg-inline" role="group" aria-label={m.settingsThemeRow}>
        <button
          type="button"
          class={["seg-opt", theme === "light" && "active"]}
          onclick={() => onSetTheme("light")}
        >
          <Icon name="sun" size={12} />
          <span>{m.themeLight}</span>
        </button>
        <button
          type="button"
          class={["seg-opt", theme === "dark" && "active"]}
          onclick={() => onSetTheme("dark")}
        >
          <Icon name="moon" size={12} />
          <span>{m.themeDark}</span>
        </button>
      </div>
    </div>

    <div class="setting-row">
      <span class="row-title">{m.settingsLocaleRow}</span>
      <div class="seg-inline" role="group" aria-label={m.settingsLocaleRow}>
        <button
          type="button"
          class={["seg-opt", locale === "zh-CN" && "active"]}
          onclick={() => onSetLocale("zh-CN")}
        >
          简体中文
        </button>
        <button
          type="button"
          class={["seg-opt", locale === "en" && "active"]}
          onclick={() => onSetLocale("en")}
        >
          English
        </button>
      </div>
    </div>
  </div>

  {#if bootstrap}
    <!-- Managed Node & Relay Switcher -->
    <div class="sheet-section">
      <div class="sec-head-row">
        <h3 class="sec-title">{m.settingsManagedSection}</h3>
        {#if bootstrap.managed_running}
          <button
            type="button"
            class="btn btn-sm btn-danger-outline"
            onclick={() => void onStopManagedNode?.()}
          >
            {m.settingsStopNodeBtn}
          </button>
        {/if}
      </div>
      <p class="sec-desc">
        {#if bootstrap.managed_running}
          {m.settingsManagedRunning}
        {:else if bootstrap.stage === "live"}
          {m.settingsManagedExternal}
        {:else}
          {m.settingsManagedStopped}
        {/if}
      </p>

      <div class="active-relay-summary">
        <span class="summary-label">{m.settingsCurrentRelayLabel}</span>
        <span class="summary-pill">
          {activeRelayMode === "local_quickstart" ? m.relayModeLocalTitle : m.relayModeCrossTitle}
        </span>
        <code class="mono summary-url" data-selectable="true">{activeRelayUrl}</code>
      </div>

      {#if bootstrap.stage === "live" && !bootstrap.managed_running}
        <p class="row-hint">{m.settingsManagedExternalHint}</p>
      {:else if bootstrap.initialized && onUnlockOrRestartNode}
        <form class="managed-form" onsubmit={(e) => void handleRestartApply(e)}>
          <RelayModeSelector
            mode={selectedRelayMode}
            relayUrl={crossRelayUrl}
            allowLoopback={crossAllowLoopback}
            activeMode={activeRelayMode}
            disabled={restarting}
            ariaLabel={m.settingsManagedSection}
            {m}
            onModeChange={(next) => (selectedRelayMode = next)}
            onRelayUrlChange={(next) => (crossRelayUrl = next)}
            onAllowLoopbackChange={(next) => (crossAllowLoopback = next)}
          />

          <label class="field-col">
            <span>{m.settingsRestartPassphraseLabel}</span>
            <input
              type="password"
              autocomplete="off"
              bind:value={restartPassphrase}
              class="field mono"
              placeholder={m.settingsRestartPassphrasePlaceholder}
              disabled={restarting}
            />
          </label>

          <button type="submit" class="ts-button full-btn" disabled={restarting}>
            {#if restarting}
              {m.settingsRestarting}
            {:else if bootstrap.managed_running}
              {m.settingsRestartApplyBtn}
            {:else}
              {m.settingsUnlockStartBtn}
            {/if}
          </button>

          {#if restartError}
            <div class="err-line" role="alert">{restartError}</div>
          {/if}
        </form>
      {/if}
    </div>

    <!-- Host AI Tool MCP Integration -->
    <div class="sheet-section">
      <div class="sec-head-row">
        <h3 class="sec-title">{m.settingsMcpSection}</h3>
        <div class="seg-inline" role="group" aria-label={m.settingsMcpFormatLabel}>
          <button
            type="button"
            class={["seg-opt", mcpFormat === "json" && "active"]}
            onclick={() => {
              mcpFormat = "json";
              mcpCopied = false;
            }}
          >
            {m.settingsMcpFormatJson}
          </button>
          <button
            type="button"
            class={["seg-opt", mcpFormat === "toml" && "active"]}
            onclick={() => {
              mcpFormat = "toml";
              mcpCopied = false;
            }}
          >
            {m.settingsMcpFormatToml}
          </button>
        </div>
      </div>
      <p class="sec-desc">{m.settingsMcpHelp}</p>

      {#if bootstrap.mcp_sidecar_path}
        <div class="mcp-path-row">
          <span class="mcp-path-label">{m.settingsMcpPathLabel}</span>
          <code class="mono mcp-path-val" data-selectable="true">{bootstrap.mcp_sidecar_path}</code>
        </div>
      {/if}

      <div class="mcp-actions">
        <button
          type="button"
          class="btn btn-primary mcp-copy-btn"
          onclick={() => void handleCopyMcp()}
        >
          <Icon name={mcpCopied ? "check" : "copy"} size={13} />
          <span>
            {mcpCopied
              ? m.settingsMcpCopied
              : mcpFormat === "toml"
                ? m.settingsMcpCopyTomlBtn
                : m.settingsMcpCopyBtn}
          </span>
        </button>
      </div>
    </div>
  {/if}

  <!-- Desktop Behavior -->
  <div class="sheet-section">
    <h3 class="sec-title">{m.settingsDesktopSection}</h3>

    <div class="setting-row">
      <div class="row-copy">
        <div class="row-title">{m.settingsTrayRow}</div>
        <div class="row-hint">{m.settingsTrayHint}</div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={minimizeToTray}
        aria-label={m.settingsTrayRow}
        class="switch"
        onclick={() => void onToggleMinimizeToTray(!minimizeToTray)}
      >
        <span class="switch-thumb"></span>
      </button>
    </div>

    <div class="setting-row">
      <div class="row-copy">
        <div class="row-title">{m.settingsAutostartRow}</div>
        <div class="row-hint">{m.settingsAutostartHint}</div>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={autostart}
        aria-label={m.settingsAutostartRow}
        class="switch"
        onclick={() => void onToggleAutostart(!autostart)}
      >
        <span class="switch-thumb"></span>
      </button>
    </div>
  </div>

  <!-- Collapsible Advanced Manual Control Plane Connection -->
  <div class="sheet-section">
    <button
      type="button"
      class="diag-toggle"
      aria-expanded={showAdvancedConnect}
      onclick={() => (showAdvancedConnect = !showAdvancedConnect)}
    >
      <span>{m.settingsAdvancedConnToggle}</span>
      <span class={["chev", showAdvancedConnect && "open"]}>
        <Icon name="chevron" size={13} />
      </span>
    </button>

    <Collapsible open={showAdvancedConnect}>
      <div class="adv-connect-inner">
        <div class="sec-head-row">
          <span class="row-title">{m.settingsModeSection}</span>
          <button
            type="button"
            class="btn btn-sm btn-secondary"
            onclick={() => void onProbeLocal()}
          >
            <Icon name="refresh" size={12} />
            <span>{m.settingsProbeBtn}</span>
          </button>
        </div>
        <p class="sec-desc">{m.settingsModeHelp}</p>

        <form class="connect-form" onsubmit={(e) => void handleConnect(e)}>
          <label class="field-col">
            <span>{m.settingsUrlLabel}</span>
            <input bind:value={manualUrl} class="field mono" placeholder="http://127.0.0.1:41234" />
          </label>
          <label class="field-col">
            <span>{m.settingsTokenLabel}</span>
            <input
              type="password"
              autocomplete="off"
              bind:value={manualToken}
              class="field mono"
              placeholder={m.settingsTokenPlaceholder}
            />
          </label>
          <button type="submit" class="btn btn-primary" disabled={connecting}>
            {connecting ? m.settingsConnecting : m.settingsConnectBtn}
          </button>
        </form>

        {#if connectError}
          <div class="err-line" role="alert">{connectError}</div>
        {/if}
      </div>
    </Collapsible>
  </div>

  <!-- Collapsible Technical Diagnostics -->
  <div class="sheet-section">
    <button
      type="button"
      class="diag-toggle"
      aria-expanded={showDiagnostics}
      onclick={() => (showDiagnostics = !showDiagnostics)}
    >
      <span>{m.settingsDiagnosticsToggle}</span>
      <span class={["chev", showDiagnostics && "open"]}>
        <Icon name="chevron" size={13} />
      </span>
    </button>

    <Collapsible open={showDiagnostics}>
      <dl class="facts-grid diag-grid">
        <dt>Org ID</dt>
        <dd class="mono" data-selectable="true">{status.node.org_id}</dd>
        <dt>Principal</dt>
        <dd class="mono">{status.node.principal_id} / {status.node.harness_id}</dd>
        <dt>Fingerprint</dt>
        <dd class="mono" data-selectable="true">{status.node.org_key_fingerprint || "-"}</dd>
        <dt>Relay URL</dt>
        <dd class="mono">{status.relay.relay_url || "-"}</dd>
        <dt>Oracle</dt>
        <dd class="mono">
          {status.oracle.with_local_oracle
            ? "local + configured"
            : status.oracle.configured
              ? "external"
              : "none"}
        </dd>
        {#if discovery}
          <dt>Discovery</dt>
          <dd class="mono">{discovery.info_path} (pid={discovery.pid ?? "-"})</dd>
        {/if}
      </dl>
    </Collapsible>
  </div>
</DetailSheet>

<style>
  .sheet-section {
    padding-top: var(--space-4);
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .sheet-section.first {
    border-top: 0;
    padding-top: 0;
  }

  .sec-title {
    margin: 0;
    font-size: var(--text-body);
    font-weight: var(--weight-title);
    color: var(--ink);
    min-width: 0;
  }

  .sec-head-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px 10px;
  }

  .sec-head-row > :first-child {
    min-width: 0;
  }

  .sec-head-row > .btn,
  .sec-head-row > .seg-inline {
    flex: none;
  }

  .sec-desc {
    margin: 2px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
    line-height: var(--leading-sub);
  }

  .setting-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-3);
  }

  .row-copy {
    min-width: 0;
  }

  .row-title {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .row-hint {
    margin: 2px 0 0;
    font-size: var(--text-meta);
    color: var(--muted);
    line-height: var(--leading-sub);
  }

  .seg-inline {
    display: inline-flex;
    height: 28px;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
    flex: none;
  }

  .seg-opt {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 0 10px;
    border-radius: var(--radius-sm);
    font-size: var(--text-sub);
    color: var(--muted);
    transition: background-color 140ms var(--ease-out-quint), color 140ms var(--ease-out-quint);
  }

  .seg-opt:hover {
    color: var(--ink);
  }

  .seg-opt.active {
    background: var(--surface);
    color: var(--ink);
    font-weight: var(--weight-medium);
    box-shadow: var(--shadow-active-nav);
  }

  .active-relay-summary {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    flex-wrap: wrap;
    padding: 9px var(--space-3);
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    font-size: var(--text-sub);
  }

  .summary-label {
    color: var(--muted);
  }

  .summary-pill {
    padding: 1px 7px;
    border-radius: 999px;
    background: var(--ok-soft);
    color: var(--ok);
    font-size: var(--text-meta);
    font-weight: var(--weight-medium);
  }

  .summary-url {
    color: var(--ink);
    font-size: var(--text-meta);
    overflow-wrap: anywhere;
  }

  .managed-form,
  .connect-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .full-btn {
    width: 100%;
  }

  .mcp-path-row {
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: var(--text-sub);
  }

  .mcp-path-label {
    color: var(--muted);
  }

  .mcp-path-val {
    color: var(--ink);
    font-size: var(--text-meta);
    word-break: break-all;
  }

  .mcp-actions {
    display: flex;
    align-items: center;
    gap: var(--space-3);
  }

  .mcp-copy-btn {
    width: 100%;
    height: 34px;
  }

  .adv-connect-inner {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding-top: var(--space-2);
  }

  .err-line {
    font-size: var(--text-sub);
    color: var(--accent);
  }

  .diag-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    line-height: 1;
    color: var(--muted);
    align-self: flex-start;
    transition: color 140ms var(--ease-out-quint);
  }

  .diag-toggle:hover {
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

  .diag-grid {
    grid-template-columns: 92px minmax(0, 1fr);
    margin-top: var(--space-2);
  }
</style>
