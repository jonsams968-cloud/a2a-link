<script lang="ts">
  import { onDestroy } from "svelte";
  import Collapsible from "./Collapsible.svelte";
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
    status: NodeStatusResponse;
    theme: AppTheme;
    locale: AppLocale;
    nodeUrl?: string;
    discovery?: ControlApiDiscovery;
    bootstrap?: BootstrapStatus | null;
    autostart: boolean;
    minimizeToTray: boolean;
    m: Messages;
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
    status,
    theme,
    locale,
    nodeUrl,
    discovery,
    bootstrap = null,
    autostart,
    minimizeToTray,
    m,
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
  let showMcpConfig = $state(false);
  let showAdvancedConnect = $state(false);
  let showDiagnostics = $state(false);

  let selectedRelayMode = $state<StartupMode>("local_quickstart");
  let crossRelayUrl = $state("");
  let crossAllowLoopback = $state(false);
  let relayStateSynced = $state(false);

  let restartPassphrase = $state("");
  let restarting = $state(false);
  let restartError = $state<string | null>(null);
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
    if (!bootstrap?.mcp_config_json || !onCopyText) return;
    const ok = await onCopyText(bootstrap.mcp_config_json);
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

<section class="settings-pane" aria-label={m.settingsHeading}>
  <div class="settings-inner">
    {#if bootstrap}
      <!-- Section 1: Managed Node & Relay Control -->
      <div class="setting-section first">
        <div class="sec-head">
          <div class="sec-head-row">
            <h2>{m.settingsManagedSection}</h2>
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
          <p>
            {#if bootstrap.managed_running}
              {m.settingsManagedRunning}
            {:else if bootstrap.stage === "live"}
              {m.settingsManagedExternal}
            {:else}
              {m.settingsManagedStopped}
            {/if}
          </p>
        </div>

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

            <div class="restart-row">
              <label class="field-col flex-1">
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
              <button type="submit" class="btn btn-primary submit-col" disabled={restarting}>
                {#if restarting}
                  {m.settingsRestarting}
                {:else if bootstrap.managed_running}
                  {m.settingsRestartApplyBtn}
                {:else}
                  {m.settingsUnlockStartBtn}
                {/if}
              </button>
            </div>

            {#if restartError}
              <div class="err-line">{restartError}</div>
            {/if}
          </form>
        {/if}
      </div>

      <!-- Section 1b: Host AI Tool MCP Integration -->
      <div class="setting-section">
        <div class="sec-head">
          <h2>{m.settingsMcpSection}</h2>
          <p>{m.settingsMcpHelp}</p>
        </div>

        {#if bootstrap.mcp_sidecar_path}
          <div class="mcp-path-row">
            <span class="mcp-path-label">{m.settingsMcpPathLabel}</span>
            <code class="mono mcp-path-val" data-selectable="true">{bootstrap.mcp_sidecar_path}</code>
          </div>
        {/if}

        <div class="mode-actions">
          <button type="button" class="btn btn-primary" onclick={() => void handleCopyMcp()}>
            <Icon name={mcpCopied ? "check" : "copy"} size={13} />
            <span>{mcpCopied ? m.settingsMcpCopied : m.settingsMcpCopyBtn}</span>
          </button>

          <button
            type="button"
            class="diag-toggle"
            aria-expanded={showMcpConfig}
            onclick={() => (showMcpConfig = !showMcpConfig)}
          >
            <span>{showMcpConfig ? m.settingsMcpHideConfig : m.settingsMcpShowConfig}</span>
            <span class={["chev", showMcpConfig && "open"]}>
              <Icon name="chevron" size={13} />
            </span>
          </button>
        </div>

        <Collapsible open={showMcpConfig}>
          <pre class="code-block" data-selectable="true">{bootstrap.mcp_config_json}</pre>
        </Collapsible>
      </div>
    {/if}

    <!-- Section 2: Appearance & Language -->
    <div class={["setting-section", !bootstrap && "first"]}>
      <div class="sec-head">
        <h2>{m.settingsAppearanceSection}</h2>
      </div>

      <div class="setting-row">
        <div>
          <div class="row-title">{m.settingsThemeRow}</div>
          <div class="row-hint">{m.settingsThemeHint}</div>
        </div>
        <div class="seg-inline" role="group">
          <button
            type="button"
            class={["seg-opt", theme === "light" && "active"]}
            onclick={() => onSetTheme("light")}
          >
            {m.themeLight}
          </button>
          <button
            type="button"
            class={["seg-opt", theme === "dark" && "active"]}
            onclick={() => onSetTheme("dark")}
          >
            {m.themeDark}
          </button>
        </div>
      </div>

      <div class="setting-row">
        <div>
          <div class="row-title">{m.settingsLocaleRow}</div>
          <div class="row-hint">{m.settingsLocaleHint}</div>
        </div>
        <div class="seg-inline" role="group">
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

    <!-- Section 3: Desktop Behavior -->
    <div class="setting-section">
      <div class="sec-head">
        <h2>{m.settingsDesktopSection}</h2>
      </div>

      <div class="setting-row">
        <div>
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
        <div>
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

    <!-- Section 4: Collapsible Advanced Control Plane Connection (Developers) -->
    <div class="setting-section">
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
          <div class="sec-head">
            <div class="sec-head-row">
              <h2>{m.settingsModeSection}</h2>
              <button
                type="button"
                class="btn btn-sm btn-secondary"
                onclick={() => void onProbeLocal()}
              >
                <Icon name="refresh" size={12} />
                <span>{m.settingsProbeBtn}</span>
              </button>
            </div>
            <p>{m.settingsModeHelp}</p>
          </div>

          <form class="connect-form" onsubmit={(e) => void handleConnect(e)}>
            <label class="field-col url-col">
              <span>{m.settingsUrlLabel}</span>
              <input bind:value={manualUrl} class="field mono" placeholder="http://127.0.0.1:41234" />
            </label>
            <label class="field-col token-col">
              <span>{m.settingsTokenLabel}</span>
              <input
                type="password"
                autocomplete="off"
                bind:value={manualToken}
                class="field mono"
                placeholder={m.settingsTokenPlaceholder}
              />
            </label>
            <button type="submit" class="btn btn-primary submit-col" disabled={connecting}>
              {connecting ? m.settingsConnecting : m.settingsConnectBtn}
            </button>
          </form>

          {#if connectError}
            <div class="err-line">{connectError}</div>
          {/if}
        </div>
      </Collapsible>
    </div>

    <!-- Section 5: Collapsible Technical Diagnostics -->
    <div class="setting-section last">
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
          <dt>Key Fingerprint</dt>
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
  </div>
</section>

<style>
  .settings-pane {
    height: 100%;
    overflow-y: auto;
    background: var(--bg);
    padding: var(--space-4) var(--space-6) 40px;
  }

  .settings-inner {
    max-width: 680px;
    display: flex;
    flex-direction: column;
  }

  .setting-section {
    padding: var(--space-4) 0;
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .setting-section.first {
    border-top: 0;
    padding-top: var(--space-1);
  }

  .setting-section.last {
    padding-bottom: 0;
  }

  .sec-head h2 {
    margin: 0;
    font-size: var(--text-body);
    font-weight: var(--weight-title);
    color: var(--ink);
  }

  .sec-head-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .sec-head p {
    margin: 3px 0 0;
    font-size: var(--text-sub);
    color: var(--muted);
    line-height: var(--leading-sub);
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
  }

  .mode-actions {
    display: flex;
    align-items: center;
    gap: var(--space-3);
    flex-wrap: wrap;
  }

  .seg-inline {
    display: inline-flex;
    height: 30px;
    padding: 2px;
    border-radius: var(--radius-md);
    background: var(--rail);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .seg-opt {
    padding: 0 var(--space-3);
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

  .adv-connect-inner {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding-top: var(--space-2);
  }

  .connect-form {
    display: grid;
    grid-template-columns: 1fr 1fr auto;
    gap: 10px;
    align-items: end;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: var(--text-meta);
    color: var(--muted);
  }

  .submit-col {
    height: 32px;
  }

  .err-line {
    font-size: var(--text-sub);
    color: var(--accent);
  }

  .setting-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-4);
  }

  .row-title {
    font-size: var(--text-body);
    font-weight: var(--weight-medium);
    color: var(--ink);
  }

  .row-hint {
    font-size: var(--text-sub);
    color: var(--muted);
    margin-top: 2px;
  }

  .diag-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: var(--text-sub);
    font-weight: var(--weight-medium);
    color: var(--muted);
    align-self: flex-start;
    transition: color 140ms var(--ease-out-quint);
  }
  .diag-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    transition: transform 200ms var(--ease-out-quart);
  }
  .chev.open {
    transform: rotate(180deg);
  }

  .diag-grid {
    grid-template-columns: 120px minmax(0, 1fr);
    margin-top: var(--space-2);
  }

  .managed-form {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .restart-row {
    display: flex;
    align-items: flex-end;
    gap: 10px;
  }

  .flex-1 {
    flex: 1;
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
    word-break: break-all;
  }

  @media (max-width: 720px) {
    .connect-form,
    .restart-row {
      grid-template-columns: 1fr;
      flex-direction: column;
      align-items: stretch;
    }
  }
</style>
