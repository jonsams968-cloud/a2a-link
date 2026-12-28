<script lang="ts">
  import { onDestroy } from "svelte";
  import logoUrl from "../assets/logo.png";
  import Icon from "./Icon.svelte";
  import RelayModeSelector from "./RelayModeSelector.svelte";
  import { DEFAULT_LOCAL_RELAY_URL, inferRelayMode } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, AppTheme, BootstrapStatus, StartupMode } from "../types/a2a";

  interface Props {
    bootstrap: BootstrapStatus;
    theme: AppTheme;
    locale: AppLocale;
    m: Messages;
    onToggleTheme: () => void;
    onToggleLocale: () => void;
    onSetupAndStart: (params: {
      org: string;
      principal: string;
      mode: StartupMode;
      relayUrl?: string;
      allowInsecureLoopback: boolean;
      passphrase: string;
    }) => Promise<void>;
    onUnlockAndStart: (
      passphrase: string,
      relayUrl?: string,
      allowInsecureLoopback?: boolean,
      relayMode?: StartupMode,
    ) => Promise<void>;
    onConnectManual?: (url: string, token: string) => Promise<void>;
    onProbeLocal?: () => Promise<boolean>;
  }

  let {
    bootstrap,
    theme,
    locale,
    m,
    onToggleTheme,
    onToggleLocale,
    onSetupAndStart,
    onUnlockAndStart,
    onConnectManual,
    onProbeLocal,
  }: Props = $props();

  let step = $state<1 | 2>(1);
  let orgId = $state("");
  let principalId = $state("");
  let passphrase = $state("");
  let confirmPassphrase = $state("");
  let startupMode = $state<StartupMode>("local_quickstart");
  let relayUrl = $state("");
  let allowLoopback = $state(false);

  let switchRelayOpen = $state(false);
  let unlockMode = $state<StartupMode>("local_quickstart");
  let unlockRelayUrl = $state("");
  let unlockAllowLoopback = $state(false);
  let unlockSyncInit = $state(false);

  let manualOpen = $state(false);
  let manualUrl = $state("http://127.0.0.1:41234");
  let manualToken = $state("");
  let manualBusy = $state(false);
  let manualError = $state<string | null>(null);

  let busy = $state(false);
  let errorMsg = $state<string | null>(null);

  let savedRelayMode = $derived(
    inferRelayMode(
      bootstrap.configured_relay_url,
      bootstrap.managed_relay_running,
      bootstrap.configured_relay_mode,
    ),
  );

  $effect(() => {
    if (!orgId && bootstrap.suggested_org) {
      orgId = bootstrap.suggested_org;
    }
    if (!principalId && bootstrap.suggested_principal) {
      principalId = bootstrap.suggested_principal;
    }
  });

  $effect(() => {
    if (!unlockSyncInit && bootstrap.stage === "needs_unlock") {
      unlockSyncInit = true;
      unlockMode = savedRelayMode;
      if (savedRelayMode === "cross_device" && bootstrap.configured_relay_url) {
        unlockRelayUrl = bootstrap.configured_relay_url;
        unlockAllowLoopback = bootstrap.allow_insecure_loopback;
      }
    }
  });

  function isValidIdentifier(raw: string): boolean {
    const trimmed = raw.trim();
    return (
      trimmed.length >= 1 &&
      trimmed.length <= 64 &&
      trimmed !== "." &&
      trimmed !== ".." &&
      !trimmed.includes("..") &&
      /^[A-Za-z0-9._-]+$/.test(trimmed)
    );
  }

  function clearSecrets() {
    passphrase = "";
    confirmPassphrase = "";
    manualToken = "";
  }

  onDestroy(clearSecrets);

  function goStep2() {
    errorMsg = null;
    if (!isValidIdentifier(orgId) || !isValidIdentifier(principalId)) {
      errorMsg = m.onboardErrInvalidId;
      return;
    }
    if (passphrase.length < 8) {
      errorMsg = m.onboardErrPassphraseShort;
      return;
    }
    if (passphrase !== confirmPassphrase) {
      errorMsg = m.onboardErrPassphraseMismatch;
      return;
    }
    step = 2;
  }

  async function submitSetup(e: SubmitEvent) {
    e.preventDefault();
    errorMsg = null;
    if (!bootstrap.sidecars_ready) {
      errorMsg = bootstrap.sidecar_error || m.onboardErrSidecarMissing;
      return;
    }
    if (startupMode === "cross_device" && !relayUrl.trim()) {
      errorMsg = m.onboardErrRelayRequired;
      return;
    }
    busy = true;
    try {
      await onSetupAndStart({
        org: orgId.trim(),
        principal: principalId.trim(),
        mode: startupMode,
        relayUrl: startupMode === "cross_device" ? relayUrl.trim() : undefined,
        allowInsecureLoopback: startupMode === "cross_device" ? allowLoopback : true,
        passphrase,
      });
      clearSecrets();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function submitUnlock(e: SubmitEvent) {
    e.preventDefault();
    errorMsg = null;
    if (!bootstrap.sidecars_ready) {
      errorMsg = bootstrap.sidecar_error || m.onboardErrSidecarMissing;
      return;
    }
    if (!passphrase) {
      errorMsg = m.onboardErrPassphraseEmpty;
      return;
    }

    let nextRelayUrl: string | undefined;
    let nextAllowLoopback: boolean | undefined;
    let nextRelayMode: StartupMode | undefined;
    if (switchRelayOpen) {
      nextRelayMode = unlockMode;
      if (unlockMode === "local_quickstart") {
        nextRelayUrl = DEFAULT_LOCAL_RELAY_URL;
        nextAllowLoopback = true;
      } else {
        if (!unlockRelayUrl.trim()) {
          errorMsg = m.onboardErrRelayRequired;
          return;
        }
        nextRelayUrl = unlockRelayUrl.trim();
        nextAllowLoopback = unlockAllowLoopback;
      }
    }

    busy = true;
    try {
      await onUnlockAndStart(passphrase, nextRelayUrl, nextAllowLoopback, nextRelayMode);
      clearSecrets();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }

  async function submitManualConnect(e: SubmitEvent) {
    e.preventDefault();
    if (!onConnectManual) return;
    manualError = null;
    manualBusy = true;
    try {
      await onConnectManual(manualUrl, manualToken);
      clearSecrets();
    } catch (err) {
      manualError = err instanceof Error ? err.message : String(err);
    } finally {
      manualBusy = false;
    }
  }
</script>

<div class="onboard-shell">
  <header class="onboard-top">
    <div class="brand">
      <span class="brand-mark">
        <img src={logoUrl} alt="A2A-Link" class="brand-logo" />
      </span>
      <span class="brand-name ts-title">A2A-Link</span>
    </div>

    <div class="top-actions">
      <button
        type="button"
        class="btn btn-sm btn-ghost"
        onclick={onToggleTheme}
        title={theme === "light" ? m.themeDark : m.themeLight}
        aria-label={theme === "light" ? m.themeDark : m.themeLight}
      >
        <Icon name={theme === "light" ? "moon" : "sun"} size={13} />
      </button>
      <button
        type="button"
        class="btn btn-sm btn-ghost"
        onclick={onToggleLocale}
        title={locale === "zh-CN" ? "Switch to English" : "切换为简体中文"}
      >
        <Icon name="globe" size={13} />
        <span>{m.langSwitchLabel}</span>
      </button>
    </div>
  </header>

  <main class="onboard-stage">
    <div class="onboard-card">
      {#if !bootstrap.sidecars_ready}
        <div class="warn-box">
          <strong>{m.onboardErrSidecarMissing}</strong>
          {#if bootstrap.sidecar_error}
            <span>{bootstrap.sidecar_error}</span>
          {/if}
        </div>
      {/if}

      {#if bootstrap.stage === "needs_unlock"}
        <div class="card-head">
          <h1 class="ts-title">{m.onboardUnlockTitle}</h1>
          <p>{m.onboardUnlockSubtitle}</p>
        </div>

        <dl class="facts-grid compact-facts">
          <dt>{m.onboardUnlockNodeLabel}</dt>
          <dd class="mono">
            {bootstrap.configured_org_id || "-"} / {bootstrap.configured_principal_id || "-"}
          </dd>
          <dt>{m.onboardUnlockModeLabel}</dt>
          <dd class="relay-fact-val">
            <span class="mode-pill">
              {savedRelayMode === "local_quickstart"
                ? m.relayModeLocalTitle
                : m.relayModeCrossTitle}
            </span>
            <span class="mono relay-url-muted">
              {bootstrap.configured_relay_url || DEFAULT_LOCAL_RELAY_URL}
            </span>
          </dd>
        </dl>

        <form class="stack-form" onsubmit={(e) => void submitUnlock(e)}>
          <div class="unlock-relay-bar">
            <button
              type="button"
              class="switch-link"
              aria-expanded={switchRelayOpen}
              onclick={() => (switchRelayOpen = !switchRelayOpen)}
            >
              <span>{switchRelayOpen ? m.onboardUnlockHideRelay : m.onboardUnlockSwitchRelay}</span>
              <span class={["chev", switchRelayOpen && "open"]}>
                <Icon name="chevron" size={12} />
              </span>
            </button>
          </div>

          {#if switchRelayOpen}
            <RelayModeSelector
              mode={unlockMode}
              relayUrl={unlockRelayUrl}
              allowLoopback={unlockAllowLoopback}
              activeMode={savedRelayMode}
              disabled={busy}
              ariaLabel={m.onboardUnlockModeLabel}
              {m}
              onModeChange={(next) => (unlockMode = next)}
              onRelayUrlChange={(next) => (unlockRelayUrl = next)}
              onAllowLoopbackChange={(next) => (unlockAllowLoopback = next)}
            />
          {/if}

          <label class="field-col">
            <span>{m.onboardPassphraseLabel}</span>
            <input
              type="password"
              autocomplete="off"
              bind:value={passphrase}
              class="field mono"
              placeholder={m.settingsRestartPassphrasePlaceholder}
              disabled={busy}
            />
          </label>

          {#if errorMsg}
            <div class="err-box" role="alert">{errorMsg}</div>
          {/if}

          <div class="form-actions">
            <button
              type="submit"
              class="ts-button full-btn"
              disabled={busy || !bootstrap.sidecars_ready}
            >
              {busy ? m.onboardUnlocking : m.onboardUnlockBtn}
            </button>
          </div>
        </form>
      {:else}
        <div class="step-pill">{step === 1 ? m.onboardStep1Tag : m.onboardStep2Tag}</div>
        <div class="card-head">
          <h1 class="ts-title">{m.onboardTitleSetup}</h1>
          <p>{m.onboardSubtitleSetup}</p>
        </div>

        {#if step === 1}
          <form
            class="stack-form"
            onsubmit={(e) => {
              e.preventDefault();
              goStep2();
            }}
          >
            <div class="two-cols">
              <label class="field-col">
                <span>{m.onboardOrgLabel}</span>
                <input bind:value={orgId} class="field mono" required />
              </label>
              <label class="field-col">
                <span>{m.onboardPrincipalLabel}</span>
                <input bind:value={principalId} class="field mono" required />
              </label>
            </div>

            <label class="field-col">
              <span>{m.onboardPassphraseLabel}</span>
              <input
                type="password"
                autocomplete="off"
                bind:value={passphrase}
                class="field mono"
                placeholder={m.onboardPassphrasePlaceholder}
                required
              />
            </label>

            <label class="field-col">
              <span>{m.onboardPassphraseConfirmLabel}</span>
              <input
                type="password"
                autocomplete="off"
                bind:value={confirmPassphrase}
                class="field mono"
                placeholder={m.onboardPassphraseConfirmPlaceholder}
                required
              />
            </label>

            <p class="security-note">{m.onboardPassphraseHint}</p>

            {#if errorMsg}
              <div class="err-box" role="alert">{errorMsg}</div>
            {/if}

            <div class="form-actions">
              <button type="submit" class="ts-button full-btn">
                <span>{m.onboardNextBtn}</span>
              </button>
            </div>
          </form>
        {:else}
          <form class="stack-form" onsubmit={(e) => void submitSetup(e)}>
            <RelayModeSelector
              mode={startupMode}
              {relayUrl}
              {allowLoopback}
              showRecommended={true}
              disabled={busy}
              ariaLabel={m.onboardStep2Tag}
              {m}
              onModeChange={(next) => (startupMode = next)}
              onRelayUrlChange={(next) => (relayUrl = next)}
              onAllowLoopbackChange={(next) => (allowLoopback = next)}
            />

            {#if errorMsg}
              <div class="err-box" role="alert">{errorMsg}</div>
            {/if}

            <div class="step2-actions">
              <button
                type="button"
                class="btn btn-secondary"
                disabled={busy}
                onclick={() => {
                  errorMsg = null;
                  step = 1;
                }}
              >
                {m.onboardBackBtn}
              </button>
              <button
                type="submit"
                class="ts-button flex-1"
                disabled={busy || !bootstrap.sidecars_ready}
              >
                {busy ? m.onboardStarting : m.onboardStartBtn}
              </button>
            </div>
          </form>
        {/if}
      {/if}

      {#if onConnectManual || onProbeLocal}
        <div class="manual-foot">
          <button
            type="button"
            class="switch-link"
            aria-expanded={manualOpen}
            onclick={() => (manualOpen = !manualOpen)}
          >
            <span>{m.onboardManualToggle}</span>
            <span class={["chev", manualOpen && "open"]}>
              <Icon name="chevron" size={12} />
            </span>
          </button>

          {#if manualOpen}
            <form class="manual-box" onsubmit={(e) => void submitManualConnect(e)}>
              <div class="two-cols">
                <label class="field-col">
                  <span>{m.settingsUrlLabel}</span>
                  <input
                    bind:value={manualUrl}
                    class="field mono"
                    placeholder="http://127.0.0.1:41234"
                    disabled={manualBusy}
                  />
                </label>
                <label class="field-col">
                  <span>{m.settingsTokenLabel}</span>
                  <input
                    type="password"
                    autocomplete="off"
                    bind:value={manualToken}
                    class="field mono"
                    placeholder={m.settingsTokenPlaceholder}
                    disabled={manualBusy}
                  />
                </label>
              </div>
              {#if manualError}
                <div class="err-box" role="alert">{manualError}</div>
              {/if}
              <div class="manual-actions">
                {#if onProbeLocal}
                  <button
                    type="button"
                    class="btn btn-sm btn-secondary"
                    disabled={manualBusy}
                    onclick={() => void onProbeLocal?.()}
                  >
                    <Icon name="refresh" size={12} />
                    <span>{m.settingsProbeBtn}</span>
                  </button>
                {/if}
                {#if onConnectManual}
                  <button type="submit" class="btn btn-sm btn-primary" disabled={manualBusy}>
                    {manualBusy ? m.settingsConnecting : m.settingsConnectBtn}
                  </button>
                {/if}
              </div>
            </form>
          {/if}
        </div>
      {/if}
    </div>
  </main>
</div>

<style>
  .onboard-shell {
    display: flex;
    flex-direction: column;
    height: 100vh;
    width: 100vw;
    background: var(--bg);
    color: var(--ink);
  }

  .onboard-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 50px;
    padding: 0 22px;
    border-bottom: 1px solid var(--line);
    background: var(--rail);
  }

  .brand {
    display: inline-flex;
    align-items: center;
    gap: 10px;
  }

  .brand-mark {
    width: 28px;
    height: 28px;
    border-radius: 7px;
    background: var(--surface);
    box-shadow: 0 0 0 1px var(--line);
    display: grid;
    place-items: center;
    flex: none;
  }

  .brand-logo {
    width: 20px;
    height: 20px;
    object-fit: contain;
    display: block;
  }

  :global([data-theme="dark"]) .brand-logo {
    filter: invert(1);
  }

  .brand-name {
    font-size: 14px;
    color: var(--ink);
  }

  .top-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }

  .onboard-stage {
    flex: 1;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    overflow-y: auto;
  }

  .onboard-card {
    width: 100%;
    max-width: 520px;
    padding: 26px 28px;
    border-radius: var(--radius-lg);
    background: var(--surface);
    box-shadow: var(--shadow-modal);
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  .step-pill {
    align-self: flex-start;
    padding: 3px 9px;
    border-radius: 999px;
    background: var(--rail);
    color: var(--muted);
    font-size: 11.5px;
    font-weight: 520;
  }

  .card-head h1 {
    margin: 0;
    font-size: 19px;
    color: var(--ink);
  }

  .card-head p {
    margin: 5px 0 0;
    font-size: 12.5px;
    color: var(--muted);
    line-height: 1.5;
  }

  .compact-facts {
    grid-template-columns: 92px minmax(0, 1fr);
    padding: 12px 0;
  }

  .relay-fact-val {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }

  .mode-pill {
    display: inline-flex;
    align-items: center;
    padding: 1px 7px;
    border-radius: 999px;
    background: var(--rail);
    color: var(--ink);
    font-size: 11px;
    font-weight: 550;
  }

  .relay-url-muted {
    font-size: 11.5px;
    color: var(--muted);
  }

  .unlock-relay-bar {
    display: flex;
    justify-content: flex-end;
  }

  .switch-link {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    color: var(--muted);
    transition: color 140ms var(--ease-out);
  }

  .switch-link:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    transition: transform 150ms var(--ease-out);
  }

  .chev.open {
    transform: rotate(180deg);
  }

  .stack-form {
    display: flex;
    flex-direction: column;
    gap: 13px;
  }

  .two-cols {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 10px;
  }

  .field-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: 12px;
    color: var(--ink-2);
  }

  .security-note {
    margin: 0;
    padding: 9px 11px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    color: var(--muted);
    font-size: 11.5px;
    line-height: 1.5;
  }

  .err-box,
  .warn-box {
    padding: 9px 11px;
    border-radius: var(--radius-md);
    font-size: 12px;
    line-height: 1.45;
    display: flex;
    flex-direction: column;
    gap: 3px;
  }

  .err-box {
    background: var(--accent-soft);
    color: var(--accent);
    box-shadow: inset 0 0 0 1px var(--accent-line);
  }

  .warn-box {
    background: var(--warn-soft);
    color: var(--warn);
  }

  .form-actions {
    margin-top: 4px;
  }

  .full-btn {
    width: 100%;
  }

  .step2-actions {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-top: 4px;
  }

  .flex-1 {
    flex: 1;
  }

  .manual-foot {
    border-top: 1px solid var(--line);
    padding-top: 12px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .manual-box {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
  }

  .manual-actions {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
  }

  @media (max-width: 560px) {
    .two-cols {
      grid-template-columns: 1fr;
    }
  }
</style>
