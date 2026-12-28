<script lang="ts">
  import Icon from "./Icon.svelte";
  import {
    formatApprovalView,
    formatClockTime,
    formatCountdown,
    humanizeAuditRow,
  } from "../lib/humanize";
  import type { Messages } from "../lib/i18n";
  import type {
    AppLocale,
    AppMode,
    AuditEventRow,
    NodeStatusResponse,
    PendingApproval,
  } from "../types/a2a";

  interface Props {
    status: NodeStatusResponse;
    approvals: PendingApproval[];
    approvalSyncedAtMs: number;
    recentAudit: AuditEventRow[];
    mode: AppMode;
    locale: AppLocale;
    busyKill: boolean;
    shortcutsDisabled: boolean;
    m: Messages;
    onDecide: (approvalId: string, decision: "allow_once" | "deny") => Promise<void>;
    onDismissExpired: (approvalId: string) => void;
    onSimulate: () => void;
    onResumeNode: () => Promise<void>;
    onOpenAudit: () => void;
  }

  let {
    status,
    approvals,
    approvalSyncedAtMs,
    recentAudit,
    mode,
    locale,
    busyKill,
    shortcutsDisabled,
    m,
    onDecide,
    onDismissExpired,
    onSimulate,
    onResumeNode,
    onOpenAudit,
  }: Props = $props();

  let selectedId = $state<string | null>(null);
  let selectedAuditSeq = $state<number | null>(null);
  let showTechPayload = $state(false);
  let submittingId = $state<string | null>(null);
  let submitError = $state<string | null>(null);
  let nowMs = $state(Date.now());

  // 100ms ticker for smooth countdown progress bar and accurate seconds
  $effect(() => {
    if (approvals.length === 0) return;
    nowMs = Date.now();
    const timer = window.setInterval(() => {
      nowMs = Date.now();
    }, 100);
    return () => window.clearInterval(timer);
  });

  // Keep a valid selection active whenever approvals list changes
  $effect(() => {
    if (approvals.length > 0) {
      if (!selectedId || !approvals.some((a) => a.approval_id === selectedId)) {
        selectedId = approvals[0].approval_id;
        showTechPayload = false;
        submitError = null;
      }
      selectedAuditSeq = null;
    } else {
      selectedId = null;
      if (recentAudit.length > 0 && !selectedAuditSeq) {
        selectedAuditSeq = recentAudit[0].sequence;
      }
    }
  });

  function remainingMsFor(item: PendingApproval): number {
    if (typeof item.remaining_ms === "number") {
      const elapsed = Math.max(0, nowMs - approvalSyncedAtMs);
      return Math.max(0, item.remaining_ms - elapsed);
    }
    const parsed = Date.parse(item.expires_at);
    return Number.isFinite(parsed) ? Math.max(0, parsed - nowMs) : 0;
  }

  function totalTtlFor(item: PendingApproval): number {
    if (typeof item.total_ttl_ms === "number" && item.total_ttl_ms > 0) {
      return item.total_ttl_ms;
    }
    return Math.max(item.remaining_ms ?? 60_000, 60_000);
  }

  let selectedApproval = $derived(
    approvals.find((a) => a.approval_id === selectedId) ?? approvals[0] ?? null,
  );

  let selectedApprovalRemaining = $derived(
    selectedApproval ? remainingMsFor(selectedApproval) : 0,
  );

  let selectedApprovalExpired = $derived(
    selectedApproval ? selectedApprovalRemaining <= 0 : false,
  );

  let selectedApprovalPct = $derived(
    selectedApproval
      ? Math.max(0, Math.min(100, (selectedApprovalRemaining / totalTtlFor(selectedApproval)) * 100))
      : 0,
  );

  let selectedApprovalUrgent = $derived(
    selectedApproval !== null && !selectedApprovalExpired && selectedApprovalRemaining <= 10_000,
  );

  let selectedApprovalView = $derived(
    selectedApproval ? formatApprovalView(selectedApproval, locale) : null,
  );

  let selectedAuditRow = $derived(
    recentAudit.find((r) => r.sequence === selectedAuditSeq) ?? recentAudit[0] ?? null,
  );

  let selectedAuditHuman = $derived(
    selectedAuditRow ? humanizeAuditRow(selectedAuditRow, locale) : null,
  );

  let approvalRows = $derived(
    approvals.map((item) => {
      const rem = remainingMsFor(item);
      const expired = rem <= 0;
      const urgent = !expired && rem <= 10_000;
      return {
        item,
        view: formatApprovalView(item, locale),
        rem,
        expired,
        urgent,
        isSelected: selectedApproval?.approval_id === item.approval_id,
      };
    }),
  );

  let recentRows = $derived(
    recentAudit.slice(0, 6).map((row) => ({
      row,
      human: humanizeAuditRow(row, locale),
      isAuditSel: !selectedApproval && selectedAuditRow?.sequence === row.sequence,
    })),
  );

  function dotToneClass(tone: "ok" | "warn" | "danger" | "neutral"): string {
    if (tone === "ok") return "dot-ok";
    if (tone === "danger") return "dot-danger";
    if (tone === "warn") return "dot-warn";
    return "dot-muted";
  }

  async function handleSubmit(decision: "allow_once" | "deny") {
    if (!selectedApproval || selectedApprovalExpired || submittingId) return;
    submitError = null;
    submittingId = selectedApproval.approval_id;
    try {
      await onDecide(selectedApproval.approval_id, decision);
    } catch (err) {
      submitError = err instanceof Error ? err.message : "Failed";
    } finally {
      submittingId = null;
    }
  }

  function onWindowKeydown(e: KeyboardEvent) {
    if (shortcutsDisabled || !selectedApproval || selectedApprovalExpired || submittingId) return;
    const target = e.target as HTMLElement | null;
    if (
      target &&
      (target.tagName === "INPUT" ||
        target.tagName === "TEXTAREA" ||
        target.tagName === "SELECT" ||
        target.isContentEditable)
    ) {
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === "y" || e.key === "Y") {
      e.preventDefault();
      void handleSubmit("allow_once");
    } else if (e.key === "n" || e.key === "N") {
      e.preventDefault();
      void handleSubmit("deny");
    }
  }
</script>

<svelte:window onkeydown={onWindowKeydown} />

<div class="workspace-split">
  <section class="workspace-main" aria-label={m.approvalsHeading}>
    {#if status.kill_switch.active}
      <div class="kill-banner">
        <div class="kill-copy">
          <strong>{m.killSwitchBannerTitle}</strong>
          <span>{m.killSwitchBannerDetail}</span>
        </div>
        <button
          type="button"
          class="btn btn-sm btn-danger-solid"
          disabled={busyKill}
          onclick={() => void onResumeNode()}
        >
          {m.killSwitchResume}
        </button>
      </div>
    {/if}

    <!-- Pending queue section -->
    <div class="section-head">
      <div class="section-title-group">
        <h1 class="ts-title section-h1">{m.approvalsHeading}</h1>
        <span class="section-meta nums">
          {#if approvals.length > 0}
            {approvals.length} {m.approvalsPendingSuffix}
          {:else}
            0 {m.approvalsPendingSuffix}
          {/if}
        </span>
      </div>
      {#if approvals.length > 0}
        <span class="shortcut-hint">{m.approvalShortcutsHint}</span>
      {/if}
    </div>

    {#if approvals.length > 0}
      <div class="table-head queue-cols">
        <span>{m.colRequest}</span>
        <span>{m.colSource}</span>
        <span>{m.fieldTarget}</span>
        <span class="right">{m.colRemaining}</span>
      </div>

      <div class="table-body">
        {#each approvalRows as entry (entry.item.approval_id)}
          <button
            type="button"
            class={[
              "table-row",
              "queue-cols",
              entry.isSelected && "selected",
              (entry.urgent || entry.expired) && "urgent",
            ]}
            data-approval-id={entry.item.approval_id}
            onclick={() => {
              selectedId = entry.item.approval_id;
              showTechPayload = false;
              submitError = null;
            }}
          >
            <span class="cell-primary">
              <span class={["dot", entry.urgent || entry.expired ? "dot-danger" : "dot-warn"]}></span>
              <span class="truncate">{entry.view.title}</span>
            </span>
            <span class="cell-muted truncate">{entry.view.callerName}</span>
            <span class="cell-muted truncate">{entry.view.targetName}</span>
            <span class={["cell-time", "right", "mono", "nums", (entry.urgent || entry.expired) && "text-danger"]}>
              {entry.expired ? (locale === "en" ? "Expired" : "已超时") : formatCountdown(entry.rem)}
            </span>
          </button>
        {/each}
      </div>
    {:else}
      <div class="empty-block">
        <p class="empty-title">{m.approvalsEmptyTitle}</p>
        <p class="empty-desc">{m.approvalsEmptyBody}</p>
      </div>
    {/if}

    <!-- Recent verified activity directly below so workspace stays alive and useful -->
    {#if recentAudit.length > 0}
      <div class="section-head sub-head">
        <h2 class="section-h2">{m.approvalsRecentHeading}</h2>
        <button type="button" class="link-btn" onclick={onOpenAudit}>
          {m.approvalsViewAllAudit}
        </button>
      </div>

      <div class="table-head recent-cols">
        <span>{m.colTime}</span>
        <span>{m.colStatus}</span>
        <span>{m.colEvent}</span>
        <span>{m.colDevice}</span>
      </div>

      <div class="table-body">
        {#each recentRows as entry (entry.row.sequence)}
          <button
            type="button"
            class={["table-row", "recent-cols", entry.isAuditSel && "selected-neutral"]}
            onclick={() => {
              if (!selectedApproval) {
                selectedAuditSeq = entry.row.sequence;
              } else {
                onOpenAudit();
              }
            }}
          >
            <span class="cell-muted mono nums">{formatClockTime(entry.row.event.occurred_at)}</span>
            <span class={["cell-status", entry.human.tone === "danger" && "text-danger"]}>
              <span class={["dot", dotToneClass(entry.human.tone)]}></span>
              <span>{entry.human.outcomeLabel}</span>
            </span>
            <span class="cell-primary truncate">{entry.human.title}</span>
            <span class="cell-muted truncate">{entry.human.sourceName}</span>
          </button>
        {/each}
      </div>
    {/if}
  </section>

  <!-- Right 364px Inspector -->
  <aside class="workspace-inspector" aria-label="Inspector">
    {#if selectedApproval && selectedApprovalView}
      <div class="progress-rail">
        <div
          class={["progress-fill", (selectedApprovalUrgent || selectedApprovalExpired) && "danger"]}
          style="width: {selectedApprovalPct}%"
        ></div>
      </div>

      <div class="inspector-body">
        <div class="insp-top-meta">
          <span class={["insp-state", (selectedApprovalUrgent || selectedApprovalExpired) && "danger"]}>
            <span
              class={["dot", selectedApprovalUrgent || selectedApprovalExpired ? "dot-danger" : "dot-warn"]}
            ></span>
            <span>
              {selectedApprovalExpired
                ? locale === "en"
                  ? "Blocked · timed out"
                  : "已超时自动阻断"
                : locale === "en"
                  ? "Waiting for confirmation"
                  : "等待单次确认"}
            </span>
          </span>
          <span class={["mono", "nums", "insp-timer", (selectedApprovalUrgent || selectedApprovalExpired) && "text-danger"]}>
            {selectedApprovalExpired ? "0:00" : formatCountdown(selectedApprovalRemaining)}
          </span>
        </div>

        <div class="insp-heading">
          <h2 class="ts-title">{selectedApprovalView.title}</h2>
          <p class="insp-sub">
            {selectedApprovalExpired ? m.approvalExpiredNote : m.approvalScopeNotice}
          </p>
        </div>

        <dl class="facts-grid">
          <dt>{m.fieldCaller}</dt>
          <dd>{selectedApprovalView.callerName}</dd>
          <dt>{m.fieldTarget}</dt>
          <dd>{selectedApprovalView.targetName}</dd>
          <dt>{m.fieldTemplate}</dt>
          <dd class="mono">{selectedApprovalView.templateName}</dd>
        </dl>

        {#if selectedApprovalView.paramPairs.length > 0}
          <div class="param-block">
            <div class="block-label">{m.fieldParams}</div>
            <dl class="param-list">
              {#each selectedApprovalView.paramPairs as pair}
                <div class="param-row">
                  <dt>{pair.label}</dt>
                  <dd class="mono" data-selectable="true">{pair.value}</dd>
                </div>
              {/each}
            </dl>
          </div>
        {/if}

        <div class="tech-wrap">
          <button
            type="button"
            class="tech-toggle"
            aria-expanded={showTechPayload}
            onclick={() => (showTechPayload = !showTechPayload)}
          >
            <span>{m.techPayloadToggle}</span>
            <span class={["chev", showTechPayload && "open"]}>
              <Icon name="chevron" size={13} />
            </span>
          </button>

          {#if showTechPayload}
            <pre class="code-block" data-selectable="true">{`approval_id:  ${selectedApproval.approval_id}
caller_org:   ${selectedApproval.caller_org_id}
instance_id:  ${selectedApproval.caller_instance_id || "-"}
request_hash: ${selectedApproval.request_hash || "-"}

${JSON.stringify(selectedApproval.params_summary || {}, null, 2)}`}</pre>
          {/if}
        </div>

        {#if submitError}
          <div class="inline-error">{submitError}</div>
        {/if}
      </div>

      <div class="inspector-footer">
        {#if selectedApprovalExpired}
          <div class="footer-btn-row">
            <button
              type="button"
              class="btn btn-secondary btn-lg flex-1"
              onclick={() => onDismissExpired(selectedApproval.approval_id)}
            >
              {m.approvalDismissExpired}
            </button>
            {#if mode === "demo"}
              <button
                type="button"
                class="ts-button flex-1"
                onclick={onSimulate}
              >
                {m.approvalDismissNew}
              </button>
            {/if}
          </div>
        {:else}
          <div class="footer-btn-row">
            <button
              type="button"
              class="btn btn-secondary btn-lg flex-1"
              disabled={submittingId !== null}
              onclick={() => void handleSubmit("deny")}
            >
              <span>{m.approvalDeny}</span>
              <kbd>N</kbd>
            </button>
            <button
              type="button"
              class="ts-button flex-1"
              disabled={submittingId !== null}
              onclick={() => void handleSubmit("allow_once")}
            >
              <span>{submittingId ? m.approvalSigning : m.approvalAllowOnce}</span>
              {#if !submittingId}<kbd>Y</kbd>{/if}
            </button>
          </div>
        {/if}
      </div>
    {:else if selectedAuditRow && selectedAuditHuman}
      <div class="inspector-body">
        <div class="insp-top-meta">
          <span class={["insp-state", selectedAuditHuman.tone === "danger" && "danger"]}>
            <span class={["dot", dotToneClass(selectedAuditHuman.tone)]}></span>
            <span>{selectedAuditHuman.outcomeLabel}</span>
          </span>
          <span class="mono nums insp-timer">#{selectedAuditRow.sequence}</span>
        </div>

        <div class="insp-heading">
          <h2 class="ts-title">{selectedAuditHuman.title}</h2>
          {#if selectedAuditHuman.reasonDetail}
            <p class="insp-sub text-danger">{selectedAuditHuman.reasonDetail}</p>
          {/if}
        </div>

        <dl class="facts-grid">
          <dt>{m.auditFieldActor}</dt>
          <dd>{selectedAuditHuman.sourceName}</dd>
          <dt>{m.auditFieldTime}</dt>
          <dd class="mono nums">{formatClockTime(selectedAuditRow.event.occurred_at)}</dd>
          <dt>{m.auditFieldHash}</dt>
          <dd class="mono truncate" data-selectable="true">{selectedAuditRow.event.event_hash || "-"}</dd>
        </dl>
      </div>
    {:else}
      <div class="inspector-body empty-insp">{m.selectItemPrompt}</div>
    {/if}
  </aside>
</div>

<style>
  .kill-banner {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 18px;
    background: var(--accent-soft);
    border-bottom: 1px solid var(--accent-line);
  }

  .kill-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }

  .kill-copy strong {
    font-size: 13px;
    font-weight: 600;
    color: var(--accent);
  }

  .kill-copy span {
    font-size: 12px;
    color: var(--ink-2);
  }

  .section-head {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    padding: 18px 18px 10px;
  }

  .sub-head {
    padding-top: 22px;
    border-top: 1px solid var(--line);
    margin-top: 8px;
  }

  .section-title-group {
    display: flex;
    align-items: baseline;
    gap: 10px;
  }

  .section-h1 {
    margin: 0;
    font-size: 16px;
    color: var(--ink);
  }

  .section-h2 {
    margin: 0;
    font-size: 13px;
    font-weight: 560;
    color: var(--ink);
  }

  .section-meta {
    font-size: 12px;
    color: var(--muted);
  }

  .shortcut-hint {
    font-size: 11.5px;
    color: var(--faint);
  }

  .link-btn {
    font-size: 12px;
    color: var(--muted);
  }
  .link-btn:hover {
    color: var(--ink);
    text-decoration: underline;
  }

  .table-head {
    display: grid;
    align-items: center;
    gap: 0 12px;
    height: 30px;
    padding: 0 18px;
    font-size: 11.5px;
    color: var(--faint);
    border-bottom: 1px solid var(--line);
  }

  .queue-cols {
    grid-template-columns: minmax(170px, 1.4fr) minmax(110px, 1fr) minmax(110px, 0.9fr) 72px;
  }

  .recent-cols {
    grid-template-columns: 76px 86px minmax(160px, 1.4fr) minmax(110px, 0.9fr);
  }

  .table-body {
    display: flex;
    flex-direction: column;
  }

  .table-row {
    position: relative;
    display: grid;
    align-items: center;
    gap: 0 12px;
    height: 38px;
    width: 100%;
    padding: 0 18px;
    text-align: left;
    font-size: 13px;
    color: var(--ink);
    transition: background-color 110ms var(--ease-out);
  }

  .table-row:hover {
    background: var(--hover);
  }

  .table-row.selected {
    background: var(--selected);
  }

  .table-row.selected::before {
    content: "";
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    width: 2px;
    background: var(--accent);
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
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    font-weight: 500;
    color: var(--ink);
  }

  .cell-status {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    color: var(--ink-2);
    white-space: nowrap;
  }

  .cell-muted {
    color: var(--muted);
    font-size: 12.5px;
    min-width: 0;
  }

  .cell-time {
    font-size: 12px;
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

  .text-danger {
    color: var(--accent) !important;
  }

  .empty-block {
    padding: 26px 18px;
  }

  .empty-title {
    margin: 0;
    font-size: 13.5px;
    font-weight: 560;
    color: var(--ink);
  }

  .empty-desc {
    margin: 4px 0 0;
    font-size: 12.5px;
    color: var(--muted);
    max-width: 44ch;
  }

  /* Inspector details */
  .progress-rail {
    height: 3px;
    width: 100%;
    background: var(--line-soft);
    flex: none;
  }

  .progress-fill {
    height: 100%;
    background: var(--ink);
    transition: width 120ms linear, background-color 200ms ease;
  }

  .progress-fill.danger {
    background: var(--accent);
  }

  .insp-top-meta {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }

  .insp-state {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    font-weight: 540;
    color: var(--ink-2);
  }

  .insp-state.danger {
    color: var(--accent);
  }

  .insp-timer {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--ink);
  }

  .insp-heading h2 {
    margin: 0;
    font-size: 16px;
    line-height: 1.3;
    color: var(--ink);
  }

  .insp-sub {
    margin: 5px 0 0;
    font-size: 12.5px;
    color: var(--muted);
    line-height: 1.5;
  }

  .param-block {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .block-label {
    font-size: 11.5px;
    font-weight: 540;
    color: var(--muted);
  }

  .param-list {
    margin: 0;
    padding: 10px 12px;
    border-radius: var(--radius-md);
    background: var(--surface-subtle);
    box-shadow: inset 0 0 0 1px var(--line);
    display: flex;
    flex-direction: column;
    gap: 6px;
  }

  .param-row {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    font-size: 12px;
  }

  .param-row dt {
    color: var(--muted);
    flex: none;
  }

  .param-row dd {
    margin: 0;
    color: var(--ink);
    text-align: right;
    overflow-wrap: anywhere;
  }

  .tech-wrap {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }

  .tech-toggle {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 12px;
    color: var(--muted);
    align-self: flex-start;
  }
  .tech-toggle:hover {
    color: var(--ink);
  }

  .chev {
    display: inline-flex;
    transition: transform 160ms var(--ease-out);
  }
  .chev.open {
    transform: rotate(180deg);
  }

  .inline-error {
    padding: 8px 10px;
    border-radius: var(--radius-md);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 12px;
  }

  .footer-btn-row {
    display: flex;
    gap: 8px;
  }

  .flex-1 {
    flex: 1;
  }

  .empty-insp {
    color: var(--muted);
    font-size: 12.5px;
    justify-content: center;
    align-items: center;
    text-align: center;
  }
</style>
