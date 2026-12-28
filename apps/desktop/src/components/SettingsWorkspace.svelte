<script lang="ts">
  import { onDestroy } from "svelte";
  import Icon from "./Icon.svelte";
  import type { Messages } from "../lib/i18n";
  import type {
    AppLocale,
    AppMode,
    AppTheme,
    BootstrapStatus,
    ControlApiDiscovery,
    NodeStatusResponse,
  } from "../types/a2a";

  interface Props {
    status: NodeStatusResponse;
    mode: AppMode;
    theme: AppTheme;
    locale: AppLocale;
    nodeUrl?: string;
    discovery?: ControlApiDiscovery;
    bootstrap?: BootstrapStatus | null;
    autostart: boolean;
    minimizeToTray: boolean;
    m: Messages;
    onSwitchMode: (mode: AppMode) => Promise<void>;
    onConnectManual: (url: string, token: string) => Promise<void>;
    onStopManagedNode?: () => Promise<void>;
    onUnlockOrRestartNode?: (
      passphrase: string,
      relayUrl?: string,
      allowLoopback?: boolean,
    ) => Promise<void>;
    onCopyText?: (text: string) => Promise<boolean>;
    onSetTheme: (theme: AppTheme) => void;
    onSetLocale: (locale: AppLocale) => void;
    onToggleMinimizeToTray: (next: boolean) => Promise<void>;
    onToggleAutostart: (next: boolean) => Promise<void>;
  }

  let {
    status,
    mode,
    theme,
    locale,
    nodeUrl,
    discovery,
    bootstrap = null,
    autostart,
    minimizeToTray,
    m,
    onSwitchMode,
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
  let showDiagnostics = $state(false);

  let relayInput = $state("");
  let relayLoopback = $state(false);
  let restartPassphrase = $state("");
  let restarting = $state(false);
  let restartError = $state<string | null>(null);
  let mcpCopied = $state(false);

  $effect(() => {
    if (nodeUrl) manualUrl = nodeUrl;
  });

  $effect(() => {
    const fallbackRelay =
      bootstrap?.configured_relay_url || status.relay.relay_url || "ws://127.0.0.1:9000";
    if (!relayInput && fallbackRelay) {
      relayInput = fallbackRelay;
      relayLoopback =
        bootstrap?.allow_insecure_loopback ?? fallbackRelay.startsWith("ws://127.0.0.1");
    }
  });

  onDestroy(() => {
    restartPassphrase = "";
  });

  async function handleRestartApply(e: SubmitEvent) {
    e.preventDefault();
    if (!onUnlockOrRestartNode) return;
    restartError = null;
    restarting = true;
    try {
      await onUnlockOrRestartNode(
        restartPassphrase,
        relayInput.trim() || undefined,
        relayLoopback,
      );
      restartPassphrase = "";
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
    <h1 class="ts-title page-h1">{m.settingsHeading}</h1>

    <!-- Section 1: Node connection -->
    <div class="setting-section">
      <div class="sec-head">
        <h2>{m.settingsModeSection}</h2>
        <p>{m.settingsModeHelp}</p>
      </div>

      <div class="mode-actions">
        <div class="seg-inline" role="group">
          <button
            type="button"
            class={["seg-opt", mode === "demo" && "active"]}
            onclick={() => void onSwitchMode("demo")}
          >
            {m.modeDemo}
          </button>
          <button
            type="button"
            class={["seg-opt", mode === "live" && "active"]}
            onclick={() => void onSwitchMode("live")}
          >
            {m.modeLive}
          </button>
        </div>

        <button
          type="button"
          class="btn btn-secondary"
          onclick={() => void onSwitchMode("live")}
        >
          <Icon name="refresh" size={13} />
          <span>{m.settingsProbeBtn}</span>
        </button>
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

    {#if bootstrap}
      <!-- Section 1b: Managed Node & Relay Control -->
      <div class="setting-section">
        <div class="sec-head">
          <h2>{m.settingsManagedSection}</h2>
          <p>
            {#if bootstrap.managed_running}
              {m.settingsManagedRunning}
            {:else if mode === "live"}
              {m.settingsManagedExternal}
            {:else}
              {m.settingsManagedStopped}
            {/if}
          </p>
        </div>

        {#if bootstrap.managed_running && onStopManagedNode}
          <div class="mode-actions">
            <button
              type="button"
              class="btn btn-danger-outline"
              onclick={() => void onStopManagedNode?.()}
            >
              {m.settingsStopNodeBtn}
            </button>
          </div>
        {/if}

        {#if mode === "live" && !bootstrap.managed_running}
          <p class="row-hint">{m.settingsManagedExternalHint}</p>
        {:else if bootstrap.initialized && onUnlockOrRestartNode}
          <form class="managed-form" onsubmit={(e) => void handleRestartApply(e)}>
            <label class="field-col">
              <span>{m.settingsRelayInputLabel}</span>
              <input
                bind:value={relayInput}
                class="field mono"
                placeholder="wss://relay.example.com"
                disabled={restarting}
              />
            </label>

            <label class="check-inline">
              <input type="checkbox" bind:checked={relayLoopback} disabled={restarting} />
              <span>{m.settingsLoopbackAllowLabel}</span>
            </label>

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
                {restarting ? m.settingsRestarting : m.settingsRestartApplyBtn}
              </button>
            </div>

            {#if restartError}
              <div class="err-line">{restartError}</div>
            {/if}
          </form>
        {/if}
      </div>

      <!-- Section 1c: Host AI Tool MCP Integration -->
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

        <pre class="code-block" data-selectable="true">{bootstrap.mcp_config_json}</pre>

        <div class="mode-actions">
          <button type="button" class="btn btn-secondary" onclick={() => void handleCopyMcp()}>
            <Icon name={mcpCopied ? "check" : "copy"} size={13} />
            <span>{mcpCopied ? m.settingsMcpCopied : m.settingsMcpCopyBtn}</span>
          </button>
        </div>
      </div>
    {/if}

    <!-- Section 2: Appearance & Language -->
    <div class="setting-section">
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

    <!-- Section 4: Collapsible Technical Diagnostics -->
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

      {#if showDiagnostics}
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
      {/if}
    </div>
  </div>
</section>

<style>
  .settings-pane {
    height: 100%;
    overflow-y: auto;
    background: var(--bg);
    padding: 22px 26px 40px;
  }

  .settings-inner {
    max-width: 680px;
    display: flex;
    flex-direction: column;
  }

  .page-h1 {
    margin: 0 0 18px;
    font-size: 18px;
  }

  .setting-section {
    padding: 18px 0;
    border-top: 1px solid var(--line);
    display: flex;
    flex-direction: column;
    gap: 14px;
  }

  .setting-section.last {
    padding-bottom: 0;
  }

  .sec-head h2 {
    margin: 0;
    font-size: 13.5px;
    font-weight: 580;
    color: var(--ink);
  }

  .sec-head p {
    margin: 3px 0 0;
    font-size: 12.5px;
    color: var(--muted);
  }

  .mode-actions {
    display: flex;
    align-items: center;
    gap: 10px;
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
    padding: 0 12px;
    border-radius: var(--radius-sm);
    font-size: 12px;
    color: var(--muted);
  }
  .seg-opt:hover {
    color: var(--ink);
  }
  .seg-opt.active {
    background: var(--surface);
    color: var(--ink);
    font-weight: 540;
    box-shadow: var(--shadow-active-nav);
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
    font-size: 11.5px;
    color: var(--muted);
  }

  .submit-col {
    height: 30px;
  }

  .err-line {
    font-size: 12px;
    color: var(--accent);
  }

  .setting-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
  }

  .row-title {
    font-size: 13px;
    font-weight: 500;
    color: var(--ink);
  }

  .row-hint {
    font-size: 12px;
    color: var(--muted);
    margin-top: 2px;
  }

  .diag-toggle {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12.5px;
    color: var(--muted);
    align-self: flex-start;
  }
  .diag-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    transition: transform 160ms var(--ease-out);
  }
  .chev.open {
    transform: rotate(180deg);
  }

  .diag-grid {
    grid-template-columns: 120px minmax(0, 1fr);
  }

  .managed-form {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .check-inline {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 12px;
    color: var(--ink-2);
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
    font-size: 12px;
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
