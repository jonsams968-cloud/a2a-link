import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AgentsResponse,
  AppTheme,
  AuditEventRow,
  AuditResponse,
  BootstrapStatus,
  ComputeResponse,
  ConnectionProbeResult,
  NodeStatusResponse,
  PairingRecord,
  PendingApproval,
  StartupMode,
  SurfacesResponse,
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

export async function fetchPairings(): Promise<{ pairings: PairingRecord[] }> {
  return invoke("control_pairings");
}

export async function createPairing(
  ttl: string,
  allowInsecureLoopback: boolean,
): Promise<{ pairing_id: string; code: string; expires_at: string }> {
  return invoke("control_create_pairing", { ttl, allowInsecureLoopback });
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
