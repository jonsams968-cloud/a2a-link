<script lang="ts">
  import { onDestroy } from "svelte";
  import Icon from "./Icon.svelte";
  import type { Messages } from "../lib/i18n";
  import type { AppLocale, AppTheme, BootstrapStatus, StartupMode } from "../types/a2a";

  interface Props {
    bootstrap: BootstrapStatus;
    theme: AppTheme;
    locale: AppLocale;
    m: Messages;
    onTryDemo: () => void;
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
    onUnlockAndStart: (passphrase: string) => Promise<void>;
  }

  let {
    bootstrap,
    theme,
    locale,
    m,
    onTryDemo,
    onToggleTheme,
    onToggleLocale,
    onSetupAndStart,
    onUnlockAndStart,
  }: Props = $props();

  let step = $state<1 | 2>(1);
  let orgId = $state("");
  let principalId = $state("");
  let passphrase = $state("");
  let confirmPassphrase = $state("");
  let startupMode = $state<StartupMode>("local_quickstart");
  let relayUrl = $state("");
  let allowLoopback = $state(false);
  let busy = $state(false);
  let errorMsg = $state<string | null>(null);

  $effect(() => {
    if (!orgId && bootstrap.suggested_org) {
      orgId = bootstrap.suggested_org;
    }
    if (!principalId && bootstrap.suggested_principal) {
      principalId = bootstrap.suggested_principal;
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
    busy = true;
    try {
      await onUnlockAndStart(passphrase);
      clearSecrets();
    } catch (err) {
      errorMsg = err instanceof Error ? err.message : String(err);
    } finally {
      busy = false;
    }
  }
</script>

<div class="onboard-shell">
  <header class="onboard-top">
    <div class="brand">
      <span class="brand-mark">
        <Icon name="brand" size={14} />
      </span>
      <span class="brand-name ts-title">A2A-Link</span>
    </div>

    <div class="top-actions">
      <button
        type="button"
        class="btn btn-sm btn-ghost"
        onclick={() => {
          clearSecrets();
          onTryDemo();
        }}
      >
        {m.onboardTryDemo}
      </button>
      <button
        type="button"
        class="btn btn-sm btn-ghost"
        onclick={onToggleTheme}
        title={theme === "light" ? m.themeDark : m.themeLight}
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
          <dt>{m.onboardUnlockRelayLabel}</dt>
          <dd class="mono">{bootstrap.configured_relay_url || "ws://127.0.0.1:9000"}</dd>
        </dl>

        <form class="stack-form" onsubmit={(e) => void submitUnlock(e)}>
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
            <button type="submit" class="ts-button full-btn" disabled={busy || !bootstrap.sidecars_ready}>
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
            <div class="mode-cards" role="radiogroup" aria-label={m.onboardStep2Tag}>
              <button
                type="button"
                role="radio"
                aria-checked={startupMode === "local_quickstart"}
                class={["mode-card", startupMode === "local_quickstart" && "selected"]}
                onclick={() => (startupMode = "local_quickstart")}
              >
                <div class="mode-card-head">
                  <strong>{m.onboardModeQuickTitle}</strong>
                  <span class="rec-tag">{m.onboardModeQuickBadge}</span>
                </div>
                <p>{m.onboardModeQuickDesc}</p>
              </button>

              <button
                type="button"
                role="radio"
                aria-checked={startupMode === "cross_device"}
                class={["mode-card", startupMode === "cross_device" && "selected"]}
                onclick={() => (startupMode = "cross_device")}
              >
                <div class="mode-card-head">
                  <strong>{m.onboardModeCrossTitle}</strong>
                </div>
                <p>{m.onboardModeCrossDesc}</p>
              </button>
            </div>

            {#if startupMode === "cross_device"}
              <div class="cross-box">
                <label class="field-col">
                  <span>{m.onboardRelayLabel}</span>
                  <input
                    bind:value={relayUrl}
                    class="field mono"
                    placeholder={m.onboardRelayPlaceholder}
                    disabled={busy}
                  />
                </label>

                <label class="check-row">
                  <input type="checkbox" bind:checked={allowLoopback} disabled={busy} />
                  <span>{m.onboardLoopbackAllow}</span>
                </label>
              </div>
            {/if}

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
    height: 48px;
    padding: 0 20px;
    border-bottom: 1px solid var(--line);
    background: var(--rail);
  }

  .brand {
    display: inline-flex;
    align-items: center;
    gap: 9px;
  }

  .brand-mark {
    width: 24px;
    height: 24px;
    border-radius: 6px;
    background: var(--ink);
    color: var(--bg);
    display: grid;
    place-items: center;
  }

  .brand-name {
    font-size: 13.5px;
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

  .mode-cards {
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .mode-card {
    text-align: left;
    padding: 13px 14px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line-strong);
    transition: background-color 140ms var(--ease-out), box-shadow 140ms var(--ease-out);
  }

  .mode-card:hover {
    background: var(--hover);
  }

  .mode-card.selected {
    background: var(--selected-neutral);
    box-shadow: inset 0 0 0 1.5px var(--ink);
  }

  .mode-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    font-size: 13px;
    color: var(--ink);
  }

  .rec-tag {
    padding: 2px 7px;
    border-radius: 999px;
    background: var(--ok-soft);
    color: var(--ok);
    font-size: 11px;
    font-weight: 560;
  }

  .mode-card p {
    margin: 5px 0 0;
    font-size: 12px;
    color: var(--muted);
    line-height: 1.45;
  }

  .cross-box {
    padding: 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }

  .check-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    font-size: 12px;
    color: var(--ink-2);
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

  @media (max-width: 560px) {
    .two-cols {
      grid-template-columns: 1fr;
    }
  }
</style>
