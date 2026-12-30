import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AgentsResponse,
  AppTheme,
  AsyncJobRecord,
  AuditEventRow,
  AuditResponse,
  BootstrapStatus,
  ComputeResponse,
  ConnectionProbeResult,
  ControlledAgentsResponse,
  DoorbellResponse,
  JobsResponse,
  NodeStatusResponse,
  PairingConfirmResponse,
  PairingLookupResponse,
  PairingPollResponse,
  PairingRecord,
  PairingRespondResponse,
  PairingStartResponse,
  PeerPolicy,
  PendingApproval,
  PendingKnock,
  StartupMode,
  StorageDropResponse,
  SurfacesResponse,
  TransferResponse,
  TrustCircle,
  TrustedPeer,
} from "../types/a2a";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function probeLocalNode(): Promise<ConnectionProbeResult> {
  if (!isTauriRuntime()) {
    return {
      connected: false,
      error: "preview",
    };
  }
  return invoke<ConnectionProbeResult>("probe_local_node");
}

export async function getBootstrapStatus(): Promise<BootstrapStatus | null> {
  if (!isTauriRuntime()) {
    return null;
  }
  return invoke<BootstrapStatus>("get_bootstrap_status");
}

export async function setupAndStartNode(params: {
  org: string;
  principal: string;
  mode: StartupMode;
  relayUrl?: string;
  allowInsecureLoopback: boolean;
  passphrase: string;
}): Promise<ConnectionProbeResult> {
  if (!isTauriRuntime()) {
    throw new Error("Node initialization requires the desktop application.");
  }
  return invoke<ConnectionProbeResult>("setup_and_start_node", {
    payload: {
      org: params.org,
      principal: params.principal,
      mode: params.mode,
      relayUrl: params.relayUrl?.trim() || null,
      allowInsecureLoopback: params.allowInsecureLoopback,
      passphrase: params.passphrase,
    },
  });
}

export async function unlockAndStartNode(params: {
  passphrase: string;
  relayUrl?: string;
  allowInsecureLoopback?: boolean;
  relayMode?: StartupMode;
}): Promise<ConnectionProbeResult> {
  if (!isTauriRuntime()) {
    throw new Error("Unlocking local node requires the desktop application.");
  }
  return invoke<ConnectionProbeResult>("unlock_and_start_node", {
    passphrase: params.passphrase,
    relayUrl: params.relayUrl?.trim() || null,
    allowInsecureLoopback:
      params.allowInsecureLoopback === undefined ? null : params.allowInsecureLoopback,
    relayMode: params.relayMode ?? null,
  });
}

export async function stopManagedNode(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("stop_managed_node");
}

export async function connectManual(url: string, token: string): Promise<ConnectionProbeResult> {
  if (!isTauriRuntime()) {
    throw new Error("Manual connection requires the desktop application.");
  }
  return invoke<ConnectionProbeResult>("connect_manual", { url, token });
}

export async function disconnectNode(): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("disconnect_node");
}

export async function fetchStatus(): Promise<NodeStatusResponse> {
  return invoke<NodeStatusResponse>("control_status");
}

export async function engageKillSwitch(reason?: string): Promise<{ invalidated_sessions?: number }> {
  return invoke("control_kill", { reason: reason || null });
}

export async function resumeNode(): Promise<unknown> {
  return invoke("control_resume");
}

export async function fetchPeers(): Promise<{ peers: TrustedPeer[] }> {
  return invoke("control_peers");
}

export async function revokePeer(orgId: string): Promise<unknown> {
  return invoke("control_revoke_peer", { orgId });
}

export async function updatePeerPolicy(payload: {
  org_id: string;
  circle: TrustCircle;
  label?: string;
  policy?: PeerPolicy;
}): Promise<unknown> {
  return invoke("control_update_peer_policy", { payload });
}

export async function fetchPairings(): Promise<{ pairings: PairingRecord[] }> {
  return invoke("control_pairings");
}

export async function createPairing(
  ttl: string,
  allowInsecureLoopback: boolean,
  scoped?: {
    circle?: TrustCircle;
    label?: string;
    policy?: PeerPolicy;
  },
): Promise<{ pairing_id: string; code: string; expires_at: string; circle?: TrustCircle }> {
  if (scoped && (scoped.circle || scoped.label || scoped.policy)) {
    return invoke("control_create_scoped_pairing", {
      payload: {
        ttl,
        allow_insecure_loopback: allowInsecureLoopback,
        circle: scoped.circle,
        label: scoped.label || undefined,
        policy: scoped.policy,
      },
    });
  }
  return invoke("control_create_pairing", { ttl, allowInsecureLoopback });
}

export async function fetchKnocks(): Promise<{ knocks: PendingKnock[] }> {
  return invoke("control_knocks");
}

export async function decideKnock(payload: Record<string, unknown>): Promise<unknown> {
  return invoke("control_decide_knock", { payload });
}

export async function fetchDoorbell(): Promise<DoorbellResponse> {
  return invoke("control_doorbell");
}

export async function updateDoorbell(payload: Record<string, unknown>): Promise<DoorbellResponse> {
  return invoke("control_put_doorbell", { payload });
}

export async function fetchControlledAgents(): Promise<ControlledAgentsResponse> {
  return invoke("control_controlled_agents");
}

export async function updateControlledAgents(
  payload: Record<string, unknown>,
): Promise<ControlledAgentsResponse> {
  return invoke("control_put_controlled_agents", { payload });
}

export async function fetchTransfer(): Promise<TransferResponse> {
  return invoke("control_transfer");
}

export async function updateTransfer(payload: Record<string, unknown>): Promise<TransferResponse> {
  return invoke("control_put_transfer", { payload });
}

export async function fetchStorageDrop(): Promise<StorageDropResponse> {
  return invoke("control_storage_drop");
}

export async function updateStorageDrop(
  payload: Record<string, unknown>,
): Promise<StorageDropResponse> {
  return invoke("control_put_storage_drop", { payload });
}

export async function fetchJobs(): Promise<JobsResponse> {
  return invoke("control_jobs");
}

export async function cancelJob(jobId: string): Promise<unknown> {
  return invoke("control_cancel_job", { jobId });
}

export async function startPairing(
  ttl: string,
  allowInsecureLoopback: boolean,
): Promise<PairingStartResponse> {
  return invoke<PairingStartResponse>("control_start_pairing", {
    ttl,
    allowInsecureLoopback,
  });
}

export async function pollPairing(pairingId: string): Promise<PairingPollResponse> {
  return invoke<PairingPollResponse>("control_poll_pairing", { pairingId });
}

export async function confirmPairing(pairingId: string): Promise<PairingConfirmResponse> {
  return invoke<PairingConfirmResponse>("control_confirm_pairing", { pairingId });
}

export async function lookupPairing(
  shortCode: string,
  allowInsecureLoopback: boolean,
): Promise<PairingLookupResponse> {
  return invoke<PairingLookupResponse>("control_lookup_pairing", {
    shortCode,
    allowInsecureLoopback,
  });
}

export async function respondPairing(pairingId: string): Promise<PairingRespondResponse> {
  return invoke<PairingRespondResponse>("control_respond_pairing", { pairingId });
}

export async function acceptPairing(
  code: string,
  allowInsecureLoopback: boolean,
): Promise<{ peer_org_id: string; kind: string; imported_cards?: number; ack_code?: string }> {
  return invoke("control_accept_pairing", { code, allowInsecureLoopback });
}

export async function revokePairing(pairingId: string): Promise<unknown> {
  return invoke("control_revoke_pairing", { pairingId });
}

export async function fetchAgents(): Promise<AgentsResponse> {
  return invoke("control_agents");
}

export async function selectAgents(payload: Record<string, unknown>): Promise<{ live_reloaded?: boolean }> {
  return invoke("control_select_agents", { payload });
}

export async function fetchSurfaces(): Promise<SurfacesResponse> {
  return invoke("control_surfaces");
}

export async function updateSurfaces(payload: Record<string, unknown>): Promise<{ live_reloaded?: boolean }> {
  return invoke("control_put_surfaces", { payload });
}

export async function fetchCompute(): Promise<ComputeResponse> {
  return invoke("control_compute");
}

export async function fetchApprovals(): Promise<{ pending: PendingApproval[] }> {
  return invoke("control_approvals");
}

export async function decideApproval(
  approvalId: string,
  decision: "allow_once" | "deny",
  reason?: string,
): Promise<unknown> {
  return invoke("control_decide_approval", {
    approvalId,
    decision,
    reason: reason || null,
  });
}

export async function fetchAudit(limit = 200): Promise<AuditResponse> {
  return invoke("control_audit", { limit });
}

export async function syncTrayState(
  connected: boolean,
  pendingCount: number,
  killActive: boolean,
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("set_tray_state", { connected, pendingCount, killActive }).catch(() => {});
}

export async function syncWindowTheme(theme: AppTheme): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("set_window_theme", { theme }).catch(() => {});
}

export async function notifyNativeApproval(
  approvalId: string,
  title: string,
  body: string,
): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("notify_approval", { approvalId, title, body }).catch(() => {});
}

export async function getMinimizeToTray(): Promise<boolean> {
  if (!isTauriRuntime()) return true;
  return invoke<boolean>("get_minimize_to_tray");
}

export async function setMinimizeToTray(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("set_minimize_to_tray", { enabled });
}

export async function getAutostartEnabled(): Promise<boolean> {
  if (!isTauriRuntime()) return false;
  return invoke<boolean>("get_autostart").catch(() => false);
}

export async function setAutostartEnabled(enabled: boolean): Promise<void> {
  if (!isTauriRuntime()) return;
  await invoke("set_autostart", { enabled });
}

export async function subscribeDesktopEvents(handlers: {
  onSseStatus?: (state: string) => void;
  onSseAudit?: (row: AuditEventRow) => void;
  onSseApproval?: (pending: PendingApproval[]) => void;
  onSseKnock?: (pending: PendingKnock[]) => void;
  onSseJob?: (jobs: AsyncJobRecord[]) => void;
  onSseError?: (payload: { error?: string }) => void;
  onTrayToggleKill?: (targetActive: boolean) => void;
  onWindowFocused?: () => void;
  onRefreshRequested?: () => void;
}): Promise<() => void> {
  if (!isTauriRuntime()) return () => {};
  const unlisteners: UnlistenFn[] = [];

  if (handlers.onSseStatus) {
    unlisteners.push(
      await listen<{ state: string }>("a2a://sse-status", (e) => {
        handlers.onSseStatus?.(e.payload.state);
      }),
    );
  }
  if (handlers.onSseAudit) {
    unlisteners.push(
      await listen<AuditEventRow>("a2a://sse-audit", (e) => {
        handlers.onSseAudit?.(e.payload);
      }),
    );
  }
  if (handlers.onSseApproval) {
    unlisteners.push(
      await listen<{ pending?: PendingApproval[] }>("a2a://sse-approval", (e) => {
        if (Array.isArray(e.payload?.pending)) {
          handlers.onSseApproval?.(e.payload.pending);
        }
      }),
    );
  }
  if (handlers.onSseKnock) {
    unlisteners.push(
      await listen<{ pending?: PendingKnock[] }>("a2a://sse-knock", (e) => {
        if (Array.isArray(e.payload?.pending)) {
          handlers.onSseKnock?.(e.payload.pending);
        }
      }),
    );
  }
  if (handlers.onSseJob) {
    unlisteners.push(
      await listen<{ jobs?: AsyncJobRecord[] }>("a2a://sse-job", (e) => {
        if (Array.isArray(e.payload?.jobs)) {
          handlers.onSseJob?.(e.payload.jobs);
        }
      }),
    );
  }
  if (handlers.onSseError) {
    unlisteners.push(
      await listen<{ error?: string }>("a2a://sse-error", (e) => {
        handlers.onSseError?.(e.payload || {});
      }),
    );
  }
  if (handlers.onTrayToggleKill) {
    unlisteners.push(
      await listen<{ target_active?: boolean }>("a2a://tray-toggle-kill", (e) => {
        handlers.onTrayToggleKill?.(Boolean(e.payload?.target_active));
      }),
    );
  }
  if (handlers.onWindowFocused) {
    unlisteners.push(
      await listen("a2a://window-focused", () => {
        handlers.onWindowFocused?.();
      }),
    );
  }
  if (handlers.onRefreshRequested) {
    unlisteners.push(
      await listen("a2a://refresh-requested", () => {
        handlers.onRefreshRequested?.();
      }),
    );
  }

  return () => {
    for (const unlisten of unlisteners) unlisten();
  };
}
