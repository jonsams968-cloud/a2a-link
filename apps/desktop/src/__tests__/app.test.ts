import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/svelte";
import accessSvelteRaw from "../components/AccessWorkspace.svelte?raw";
import appSvelteRaw from "../App.svelte?raw";
import auditDetailRaw from "../components/AuditDetailContent.svelte?raw";
import auditSvelteRaw from "../components/AuditWorkspace.svelte?raw";
import cardsTsRaw from "../lib/cards.ts?raw";
import commandPaletteRaw from "../components/CommandPalette.svelte?raw";
import computeDetailRaw from "../components/ComputeDetailContent.svelte?raw";
import detailSheetRaw from "../components/DetailSheet.svelte?raw";
import onboardingSvelteRaw from "../components/OnboardingView.svelte?raw";
import overviewCardRaw from "../components/OverviewCard.svelte?raw";
import overviewSvelteRaw from "../components/OverviewWorkspace.svelte?raw";
import pairingModalRaw from "../components/PairingModal.svelte?raw";
import peerDetailRaw from "../components/PeerDetailContent.svelte?raw";
import relayModeSelectorRaw from "../components/RelayModeSelector.svelte?raw";
import settingsSheetRaw from "../components/SettingsSheet.svelte?raw";
import tooltipSvelteRaw from "../components/Tooltip.svelte?raw";
import topNavRaw from "../components/TopNav.svelte?raw";
import type {
  AgentsResponse,
  AsyncJobRecord,
  AuditResponse,
  BootstrapStatus,
  ComputeResponse,
  ControlledAgentsResponse,
  DoorbellResponse,
  NodeStatusResponse,
  PairingRecord,
  PendingApproval,
  PendingKnock,
  StartupMode,
  StorageDropResponse,
  SurfacesResponse,
  TransferResponse,
  TrustedPeer,
} from "../types/a2a";

const mockTauri = vi.hoisted(() => ({
  enabled: false,
  bootstrap: null as BootstrapStatus | null,
  status: null as NodeStatusResponse | null,
  approvals: [] as PendingApproval[],
  peers: [] as TrustedPeer[],
  pairings: [] as PairingRecord[],
  agents: { agents: [], allowed_workdir: "/tmp/work", default_agent: "codex" } as AgentsResponse,
  surfaces: { surface_roots: ["/tmp/docs"], worker_available: true } as SurfacesResponse,
  compute: { configured: true, active_on_node: true, jobs: [] } as ComputeResponse,
  audit: { verified: true, total_events: 0, events: [] } as AuditResponse,
  knocks: [] as PendingKnock[],
  doorbell: {
    config: {
      version: 1,
      enabled: false,
      cooldown_secs: 60,
      max_pending: 64,
      public_surfaces: [],
    },
    blocked_peers: [],
    public_card: null,
  } as DoorbellResponse,
  controlledAgents: {
    profiles: [],
    active_on_node: false,
    egress_proxy_enforced: true,
  } as ControlledAgentsResponse,
  transfer: {
    config: {
      version: "0.7.0",
      enabled: false,
      max_bytes: 536_870_912,
      max_concurrent: 2,
      timeout_ms: 120_000,
      default_chunk_size: 1_048_576,
    },
    active_on_node: false,
    engine: "native_http",
  } as TransferResponse,
  storageDrop: {
    config: {
      version: "0.7.0",
      enabled: false,
      root_dir: "/tmp/a2a-drop",
      max_total_bytes: 1_073_741_824,
      max_slot_bytes: 268_435_456,
      default_ttl_secs: 600,
      listen_addr: "127.0.0.1:0",
    },
    active_on_node: false,
    backend: "local",
    used_bytes: 0,
    slots: [],
  } as StorageDropResponse,
  jobs: [] as AsyncJobRecord[],
  calls: [] as Array<{ cmd: string; args: unknown }>,
  unlockError: null as string | null,
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: vi.fn(async (cmd: string, args?: unknown) => {
    mockTauri.calls.push({ cmd, args });
    switch (cmd) {
      case "probe_local_node":
        return mockTauri.status
          ? { connected: true, url: "http://127.0.0.1:41234", status: mockTauri.status }
          : { connected: false, error: "not running" };
      case "get_bootstrap_status":
        return mockTauri.bootstrap;
      case "control_status":
        return mockTauri.status;
      case "control_approvals":
        return { pending: mockTauri.approvals };
      case "control_peers":
        return { peers: mockTauri.peers };
      case "control_pairings":
        return { pairings: mockTauri.pairings };
      case "control_agents":
        return mockTauri.agents;
      case "control_select_agents": {
        const payload = (args as {
          payload?: {
            selected_agents?: string[];
            default_agent?: string;
            allowed_workdir?: string;
            agent_execution_modes?: Record<string, "safe" | "auto_tools">;
          };
        })?.payload;
        if (payload) {
          const mergedModes = {
            ...(mockTauri.agents.agent_execution_modes ?? {}),
            ...(payload.agent_execution_modes ?? {}),
          };
          mockTauri.agents = {
            ...mockTauri.agents,
            default_agent: payload.default_agent ?? mockTauri.agents.default_agent,
            allowed_workdir: payload.allowed_workdir ?? mockTauri.agents.allowed_workdir,
            agent_execution_modes: mergedModes,
            agents: mockTauri.agents.agents.map((a) => ({
              ...a,
              selected: payload.selected_agents
                ? payload.selected_agents.includes(a.id)
                : a.selected,
              execution_mode: mergedModes[a.id] ?? a.execution_mode ?? "safe",
            })),
          };
        }
        return { live_reloaded: true };
      }
      case "control_surfaces":
        return mockTauri.surfaces;
      case "control_put_surfaces": {
        const payload = (args as { payload?: { surface_roots?: string[]; max_output_bytes?: number; timeout_ms?: number } })?.payload;
        if (payload) {
          mockTauri.surfaces = {
            ...mockTauri.surfaces,
            surface_roots: payload.surface_roots ?? mockTauri.surfaces.surface_roots,
            max_output_bytes: payload.max_output_bytes ?? mockTauri.surfaces.max_output_bytes,
            timeout_ms: payload.timeout_ms ?? mockTauri.surfaces.timeout_ms,
          };
        }
        return { live_reloaded: true };
      }
      case "control_compute":
        return mockTauri.compute;
      case "control_audit":
        return mockTauri.audit;
      case "control_knocks":
        return { pending: mockTauri.knocks };
      case "control_decide_knock": {
        const a = args as { knockId: string };
        mockTauri.knocks = mockTauri.knocks.filter((k) => k.knock_id !== a.knockId);
        return { ok: true };
      }
      case "control_doorbell":
        return mockTauri.doorbell;
      case "control_put_doorbell": {
        const payload = (args as { payload?: DoorbellResponse["config"] })?.payload;
        if (payload) mockTauri.doorbell = { ...mockTauri.doorbell, config: payload };
        return { live_reloaded: true, config: mockTauri.doorbell.config };
      }
      case "control_update_peer_policy":
        return { ok: true };
      case "control_controlled_agents":
        return mockTauri.controlledAgents;
      case "control_put_controlled_agents": {
        const payload = (args as { payload?: { profiles?: ControlledAgentsResponse["profiles"] } })?.payload;
        if (payload?.profiles) {
          mockTauri.controlledAgents = { ...mockTauri.controlledAgents, profiles: payload.profiles };
        }
        return { live_reloaded: true };
      }
      case "control_transfer":
        return mockTauri.transfer;
      case "control_put_transfer": {
        const payload = (args as { payload?: TransferResponse["config"] })?.payload;
        if (payload) mockTauri.transfer = { ...mockTauri.transfer, config: payload };
        return { live_reloaded: true };
      }
      case "control_storage_drop":
        return mockTauri.storageDrop;
      case "control_put_storage_drop": {
        const payload = (args as { payload?: StorageDropResponse["config"] })?.payload;
        if (payload) mockTauri.storageDrop = { ...mockTauri.storageDrop, config: payload };
        return { live_reloaded: true };
      }
      case "control_jobs":
        return { jobs: mockTauri.jobs, active_count: mockTauri.jobs.filter((j) => j.state === "running").length };
      case "control_cancel_job": {
        const a = args as { jobId: string };
        mockTauri.jobs = mockTauri.jobs.map((j) =>
          j.job_id === a.jobId ? { ...j, state: "cancelled" } : j,
        );
        return { ok: true };
      }
      case "control_decide_approval": {
        const a = args as { approvalId: string };
        mockTauri.approvals = mockTauri.approvals.filter((x) => x.approval_id !== a.approvalId);
        return { ok: true };
      }
      case "control_revoke_peer": {
        const a = args as { orgId: string };
        mockTauri.peers = mockTauri.peers.filter((p) => p.org_id !== a.orgId);
        return { ok: true };
      }
      case "control_kill":
        if (mockTauri.status) {
          mockTauri.status = {
            ...mockTauri.status,
            kill_switch: { active: true, updated_at: new Date().toISOString() },
          };
        }
        return { invalidated_sessions: 1 };
      case "control_resume":
        if (mockTauri.status) {
          mockTauri.status = {
            ...mockTauri.status,
            kill_switch: { active: false, updated_at: new Date().toISOString() },
          };
        }
        return { ok: true };
      case "control_create_pairing":
        return {
          pairing_id: "pair_test_1",
          code: "a2a-pair-v1.test.pair_test_1",
          expires_at: new Date(Date.now() + 300_000).toISOString(),
        };
      case "unlock_and_start_node": {
        if (mockTauri.unlockError) {
          throw new Error(mockTauri.unlockError);
        }
        const payload = args as { relayUrl?: string | null; relayMode?: StartupMode | null };
        const nextRelay = payload?.relayUrl || "ws://127.0.0.1:9000";
        const nextMode: StartupMode =
          payload?.relayMode ??
          (nextRelay.startsWith("ws://127.0.0.1") ? "local_quickstart" : "cross_device");
        if (mockTauri.status) {
          mockTauri.status = {
            ...mockTauri.status,
            relay: { ...mockTauri.status.relay, relay_url: nextRelay },
          };
        }
        if (mockTauri.bootstrap) {
          mockTauri.bootstrap = {
            ...mockTauri.bootstrap,
            stage: "live",
            managed_running: true,
            managed_relay_running:
              nextMode === "local_quickstart" && nextRelay.startsWith("ws://127.0.0.1"),
            configured_relay_url: nextRelay,
            configured_relay_mode: nextMode,
          };
        }
        return { connected: true, url: "http://127.0.0.1:41234", status: mockTauri.status };
      }
      case "stop_managed_node":
        mockTauri.status = null;
        if (mockTauri.bootstrap) {
          mockTauri.bootstrap = {
            ...mockTauri.bootstrap,
            stage: "needs_unlock",
            managed_running: false,
            managed_relay_running: false,
          };
        }
        return undefined;
      case "get_autostart":
      case "get_minimize_to_tray":
        return false;
      default:
        return {};
    }
  }),
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn(async () => () => {}),
}));

import App from "../App.svelte";
import AccessWorkspace from "../components/AccessWorkspace.svelte";
import AuditWorkspace from "../components/AuditWorkspace.svelte";
import OnboardingView from "../components/OnboardingView.svelte";
import OverviewWorkspace from "../components/OverviewWorkspace.svelte";
import PairingModal from "../components/PairingModal.svelte";
import SettingsSheet from "../components/SettingsSheet.svelte";
import TopNav from "../components/TopNav.svelte";
import {
  embedPairingIntoPngBytes,
  extractPairingFromPngBytes,
  extractPngTextChunk,
  formatShortCodeDisplay,
  injectPngTextChunk,
  PNG_PAIRING_CHUNK_KEYWORD,
} from "../lib/pairingCard";
import {
  OVERVIEW_CARD_REGISTRY,
  OVERVIEW_CARDS_STORAGE_KEY,
  sanitizeCardLayout,
} from "../lib/cards";
import { getMessages } from "../lib/i18n";
import { magneticPull, pointerSurface } from "../lib/pointer";
import { encodeQrSvgData } from "../lib/qr";
import {
  resetTooltipGroupForTest,
  TOOLTIP_OPEN_DELAY_MS,
  TOOLTIP_WARM_GRACE_MS,
} from "../lib/tooltip";
import {
  formatAgentVersion,
  formatBytes,
  formatCountdown,
  formatFutureExpiry,
  formatRelayHost,
  formatSpeed,
  humanizeAuditRow,
  inferRelayMode,
} from "../lib/humanize";

function makeLiveStatus(relayUrl = "ws://127.0.0.1:9000"): NodeStatusResponse {
  return {
    node: {
      org_id: "org-studio-pc",
      principal_id: "BIGBOX",
      harness_id: "a2a-desktop",
      org_key_fingerprint: "SHA256:testfp123",
    },
    relay: {
      configured: true,
      state: "connected",
      relay_url: relayUrl,
      reconnect_attempts: 0,
    },
    oracle: {
      configured: true,
      with_local_oracle: true,
      endpoints: [],
    },
    kill_switch: { active: false },
    sessions: { active_server_sessions: 1 },
    counts: {
      peers: 1,
      selected_agents: 1,
      surface_roots: 1,
      compute_jobs: 0,
      pending_approvals: 1,
    },
  };
}

function makeApproval(id = "appr_1", jobId = "local-whisper-transcribe"): PendingApproval {
  return {
    approval_id: id,
    operation: "compute.run",
    job_id: jobId,
    caller_org_id: "org:macbook-studio",
    device_label: "RTX-4090",
    params_summary: { input_clip: "meeting.wav" },
    expires_at: new Date(Date.now() + 45_000).toISOString(),
    remaining_ms: 45_000,
    total_ttl_ms: 60_000,
  };
}

function makeBootstrap(overrides: Partial<BootstrapStatus> = {}): BootstrapStatus {
  return {
    stage: "live",
    initialized: true,
    managed_running: true,
    managed_relay_running: true,
    state_dir: "/tmp/a2a-test",
    suggested_org: "org-studio-pc",
    suggested_principal: "BIGBOX",
    configured_org_id: "org-studio-pc",
    configured_principal_id: "BIGBOX",
    configured_relay_url: "ws://127.0.0.1:9000",
    allow_insecure_loopback: true,
    with_local_oracle: true,
    sidecars_ready: true,
    mcp_sidecar_path: "/opt/A2A-Link/a2a-mcp",
    mcp_config_json: '{"mcpServers":{"a2a-link":{"command":"/opt/A2A-Link/a2a-mcp"}}}',
    mcp_config_toml:
      '[mcp_servers.a2a-link]\ncommand = "/opt/A2A-Link/a2a-mcp"\nargs = ["--state-dir", "/tmp/a2a-test"]\n\n[mcp_servers.a2a-link.env]\nA2A_KEY_PASSPHRASE = "<your-local-passphrase>"\n',
    ...overrides,
  };
}

beforeEach(() => {
  delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  window.localStorage.clear();
  document.documentElement.dataset.theme = "light";
  document.documentElement.lang = "zh-CN";
  mockTauri.enabled = false;
  mockTauri.bootstrap = null;
  mockTauri.status = null;
  mockTauri.approvals = [];
  mockTauri.peers = [];
  mockTauri.pairings = [];
  mockTauri.agents = { agents: [], allowed_workdir: "/tmp/work", default_agent: "codex" };
  mockTauri.surfaces = { surface_roots: ["/tmp/docs"], worker_available: true };
  mockTauri.compute = { configured: true, active_on_node: true, jobs: [] };
  mockTauri.audit = { verified: true, total_events: 0, events: [] };
  mockTauri.knocks = [];
  mockTauri.doorbell = {
    config: {
      version: 1,
      enabled: false,
      cooldown_secs: 60,
      max_pending: 64,
      public_surfaces: [],
    },
    blocked_peers: [],
    public_card: null,
  };
  mockTauri.controlledAgents = {
    profiles: [],
    active_on_node: false,
    egress_proxy_enforced: true,
  };
  mockTauri.transfer = {
    config: {
      version: "0.7.0",
      enabled: false,
      max_bytes: 536_870_912,
      max_concurrent: 2,
      timeout_ms: 120_000,
      default_chunk_size: 1_048_576,
    },
    active_on_node: false,
    engine: "native_http",
  };
  mockTauri.storageDrop = {
    config: {
      version: "0.7.0",
      enabled: false,
      root_dir: "/tmp/a2a-drop",
      max_total_bytes: 1_073_741_824,
      max_slot_bytes: 268_435_456,
      default_ttl_secs: 600,
      listen_addr: "127.0.0.1:0",
    },
    active_on_node: false,
    backend: "local",
    used_bytes: 0,
    slots: [],
  };
  mockTauri.jobs = [];
  mockTauri.calls = [];
  mockTauri.unlockError = null;
  resetTooltipGroupForTest();
});

afterEach(() => {
  vi.useRealTimers();
});

describe("QR encoder", () => {
  it("encodes pairing strings into valid SVG path geometry", () => {
    const res = encodeQrSvgData("a2a-pair-v1.test-code-123");
    expect(res).not.toBeNull();
    expect(res!.size).toBeGreaterThan(21);
    expect(res!.path.startsWith("M")).toBe(true);
  });
});

describe("Bilingual audit, countdown, relay & i18n parity helpers", () => {
  it("maps error codes and events into clean Chinese and English prose without raw leaks", () => {
    const blockedZh = humanizeAuditRow(
      {
        sequence: 104,
        event: {
          event_name: "cap.invoke.denied",
          occurred_at: new Date().toISOString(),
          actor: { org_id: "org:macbook-studio" },
        },
        receipt: { task_state: "failed", error_code: "PATH_OUTSIDE_SURFACE_ROOT" },
      },
      "zh-CN",
    );
    expect(blockedZh.outcomeLabel).toBe("已阻断");
    expect(blockedZh.outcomeLabel).not.toContain("PATH_OUTSIDE_SURFACE_ROOT");
    expect(blockedZh.reasonDetail).toContain("只读共享范围");

    const blockedEn = humanizeAuditRow(
      {
        sequence: 104,
        event: {
          event_name: "cap.invoke.denied",
          occurred_at: new Date().toISOString(),
          actor: { org_id: "org:macbook-studio" },
        },
        receipt: { task_state: "failed", error_code: "PATH_OUTSIDE_SURFACE_ROOT" },
      },
      "en",
    );
    expect(blockedEn.outcomeLabel).toBe("Blocked");
    expect(blockedEn.reasonDetail).toContain("read-only folders");
  });

  it("localizes every real backend audit event and protocol error code without leaking raw codes", () => {
    const realEvents = [
      "node.setup",
      "cap.grant_issued",
      "policy.decision_recorded",
      "task.completed",
      "peer.paired",
      "peer.revoked",
      "peer.pairing.created",
      "peer.pairing.accepted",
      "control.kill_switch_engaged",
      "control.kill_switch_resumed",
      "control.agents_updated",
      "control.surfaces_updated",
      "approval.requested",
      "approval.ticket_issued",
      "approval.ticket_consumed",
      "approval.granted",
      "approval.denied",
      "approval.rejected",
      "approval.expired",
      "approval.cancelled",
      "approval.disconnected",
      "approval.queue_full",
      "approval.peer_revoked",
    ];
    for (const eventName of realEvents) {
      const zh = humanizeAuditRow(
        {
          sequence: 1,
          event: { event_name: eventName, occurred_at: new Date().toISOString() },
        },
        "zh-CN",
      );
      const en = humanizeAuditRow(
        {
          sequence: 1,
          event: { event_name: eventName, occurred_at: new Date().toISOString() },
        },
        "en",
      );
      expect(zh.title).not.toContain(eventName);
      expect(en.title).not.toContain(eventName);
      expect(zh.description.length).toBeGreaterThan(4);
      expect(en.description.length).toBeGreaterThan(4);
    }

    const deniedPolicy = humanizeAuditRow(
      {
        sequence: 2,
        event: { event_name: "policy.decision_recorded", occurred_at: new Date().toISOString() },
        receipt: { task_state: "failed", error_code: "IdRevocationStateStale" },
      },
      "zh-CN",
    );
    expect(deniedPolicy.outcomeLabel).toBe("已阻断");
    expect(deniedPolicy.title).toContain("拦截");
    expect(deniedPolicy.reasonDetail).toContain("吊销状态");

    for (const code of [
      "IdRevocationStateStale",
      "PolicyDenied",
      "EnvDeadlineExceeded",
      "EnvPayloadTooLarge",
      "EnvExpired",
      "EnvInvalidSignature",
      "CapNotYetValid",
    ]) {
      const res = humanizeAuditRow(
        {
          sequence: 3,
          event: { event_name: "policy.decision_recorded", occurred_at: new Date().toISOString() },
          receipt: { task_state: "failed", error_code: code },
        },
        "en",
      );
      expect(res.reasonDetail).toBeTruthy();
      expect(res.reasonDetail).not.toContain(code);
    }

    const unknownZh = humanizeAuditRow(
      {
        sequence: 4,
        event: { event_name: "custom.future_internal_event", occurred_at: new Date().toISOString() },
      },
      "zh-CN",
    );
    expect(unknownZh.title).not.toContain("custom.future_internal_event");
  });

  it("formats countdowns cleanly, infers relay modes, and enforces 100% ZH/EN key alignment", () => {
    expect(formatCountdown(90_000)).toBe("1:30");
    expect(formatCountdown(5_000)).toBe("0:05");
    const fiveMinLater = new Date(Date.now() + 5 * 60_000).toISOString();
    expect(formatFutureExpiry(fiveMinLater, "zh-CN")).toContain("分钟后过期");
    expect(formatFutureExpiry(fiveMinLater, "en")).toContain("m left");

    expect(inferRelayMode("ws://127.0.0.1:9000", true)).toBe("local_quickstart");
    expect(inferRelayMode("ws://127.0.0.1:41222", true)).toBe("local_quickstart");
    expect(inferRelayMode("ws://127.0.0.1:41222", false, "local_quickstart")).toBe("local_quickstart");
    expect(inferRelayMode("ws://127.0.0.1:9443", false, "cross_device")).toBe("cross_device");
    expect(inferRelayMode("wss://relay.example.com", false, "local_quickstart")).toBe("cross_device");
    expect(formatRelayHost("wss://relay.example.com:8443")).toBe("relay.example.com:8443");

    const zhKeys = Object.keys(getMessages("zh-CN")).sort();
    const enKeys = Object.keys(getMessages("en")).sort();
    expect(zhKeys).toEqual(enKeys);
  });
});

describe("A2A-Link Desktop v0.6.1 Spatial Craft, Scalable Topology & Pointer Micro-Interactions", () => {
  it("shows clean connection state in non-Tauri browser preview with zero fake approvals", async () => {
    render(App);

    expect(
      await screen.findByRole("heading", { name: "请在桌面端启动或手动连接控制面" }),
    ).toBeInTheDocument();
    expect(screen.queryByText("演示")).not.toBeInTheDocument();
    expect(screen.queryByText("模拟请求")).not.toBeInTheDocument();
  });

  it("supports 3-segment floating TopNav, keyboard 1/2/3 navigation, overview topology, approval morph, quick toggles, recent activity DetailSheet, and Settings drawer", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockTauri.status = makeLiveStatus("ws://127.0.0.1:9000");
    mockTauri.bootstrap = makeBootstrap();
    mockTauri.approvals = [
      makeApproval("appr_live_1", "local-whisper-transcribe"),
      makeApproval("appr_live_2", "local-ocr-scan"),
    ];
    mockTauri.peers = [
      {
        org_id: "org:macbook-studio",
        principal_id: "alice",
        harness_id: "a2a-node",
        online: true,
        surface_descriptor: { descriptor_id: "sd1" },
        agent_surface: { selected_agents: ["codex"] },
      },
    ];
    mockTauri.agents = {
      agents: [
        {
          id: "codex",
          display_name: "Codex CLI",
          installed: true,
          selected: true,
          default: true,
          version: "1.2.0",
        },
        {
          id: "opencode",
          display_name: "OpenCode CLI",
          installed: false,
          selected: false,
          readiness: "unavailable",
        },
      ],
      allowed_workdir: "/tmp/work",
      default_agent: "codex",
    };
    mockTauri.surfaces = {
      surface_roots: ["/tmp/docs", "/tmp/Desktop"],
      worker_available: true,
    };
    mockTauri.compute = {
      configured: true,
      active_on_node: true,
      jobs: [
        {
          id: "whisper-local",
          device: "cuda:0",
          device_label: "RTX-4090",
          approval_policy: "require_approval",
          ready: true,
          timeout_ms: 30_000,
          max_output_bytes: 65_536,
          description: "Local audio transcription",
          params: [{ name: "input_clip", param_type: "string", required: true }],
        },
      ],
    };
    mockTauri.audit = {
      verified: true,
      total_events: 1,
      events: [
        {
          sequence: 1,
          event: {
            event_name: "policy.decision_recorded",
            occurred_at: new Date().toISOString(),
            actor: { org_id: "org:macbook-studio", principal_id: "alice" },
            trace_id: "trace-secret-999",
          },
        },
      ],
    };

    render(App);

    // Overview renders with 3-segment floating nav & architectural topology strip
    expect(await screen.findByRole("heading", { name: "总览" })).toBeInTheDocument();
    expect(screen.getByTestId("overview-topology")).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "主导航" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /^总览/ })).toHaveAttribute("aria-current", "page");
    expect(screen.getByRole("button", { name: "权限" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "审计" })).toBeInTheDocument();

    // Multi-approval morph focus card allows switching & approving
    expect(screen.getByText(/local-whisper-transcribe/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("tab", { name: "2 / 2" }));
    expect(screen.getByText(/local-ocr-scan/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: /^允许本次/ }));
    await waitFor(() => {
      expect(screen.getByText(/local-whisper-transcribe/)).toBeInTheDocument();
    });
    await fireEvent.click(screen.getByRole("button", { name: /^允许本次/ }));
    await waitFor(() => {
      expect(screen.queryByRole("article", { name: "待确认请求" })).not.toBeInTheDocument();
    });

    // Quick capability toggle in Overview hot-reloads via control_select_agents
    const codexSwitch = screen.getByRole("switch", { name: "Codex CLI" });
    expect(codexSwitch).toHaveAttribute("aria-checked", "true");
    await fireEvent.click(codexSwitch);
    await waitFor(() => {
      expect(mockTauri.calls.some((c) => c.cmd === "control_select_agents")).toBe(true);
    });
    expect(screen.getByRole("switch", { name: "OpenCode CLI" })).toBeDisabled();

    // Clicking recent activity opens frosted DetailSheet portaled to document.body, Esc closes it
    await fireEvent.click(screen.getByRole("button", { name: /完成访问安全检查/ }));
    const auditDialog = await screen.findByRole("dialog", { name: "审计详单" });
    expect(auditDialog.parentElement?.parentElement).toBe(document.body);
    expect(screen.queryByText(/trace-secret-999/)).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "查看开发者原始字段" }));
    expect(screen.getByText(/trace-secret-999/)).toBeInTheDocument();
    await fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "审计详单" })).not.toBeInTheDocument();

    // Keyboard shortcut '2' navigates to AccessWorkspace (merged Devices + Capabilities)
    await fireEvent.keyDown(window, { key: "2" });
    expect(await screen.findByRole("heading", { name: "权限" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "权限" })).toHaveAttribute("aria-current", "page");
    expect(screen.getByText("三圈连接与门铃")).toBeInTheDocument();
    expect(screen.getByText("本机能力边界")).toBeInTheDocument();
    expect(screen.getByText(/已共享多个目录时/)).toBeInTheDocument();

    // Clicking a trusted peer opens Device DetailSheet with revoke button
    await fireEvent.click(screen.getByRole("button", { name: /alice/ }));
    const deviceDialog = await screen.findByRole("dialog", { name: "设备详单" });
    expect(within(deviceDialog).getByText("只读目录、AI 助手 (1)")).toBeInTheDocument();
    await fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "设备详单" })).not.toBeInTheDocument();

    // Clicking a compute template opens Compute DetailSheet with schema toggle
    await fireEvent.click(screen.getByRole("button", { name: /whisper-local/ }));
    expect(await screen.findByRole("dialog", { name: "计算模板详单" })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "参数白名单 Schema" }));
    expect(screen.getByText(/input_clip: string \(required\)/)).toBeInTheDocument();
    await fireEvent.keyDown(window, { key: "Escape" });

    // Keyboard shortcut '3' navigates to full-width AuditWorkspace
    await fireEvent.keyDown(window, { key: "3" });
    expect(await screen.findByRole("heading", { name: "安全审计" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "审计" })).toHaveAttribute("aria-current", "page");

    // Keyboard shortcut '1' returns to Overview; Pause/Resume updates topology strip
    await fireEvent.keyDown(window, { key: "1" });
    expect(await screen.findByRole("heading", { name: "总览" })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "暂停" }));
    expect(await screen.findByText("节点已暂停，所有远端调用已阻断")).toBeInTheDocument();
    await fireEvent.click(screen.getAllByRole("button", { name: "恢复" })[0]);
    await waitFor(() => {
      expect(screen.queryByText("节点已暂停，所有远端调用已阻断")).not.toBeInTheDocument();
    });

    // Command palette (Ctrl+K) works and portals to document.body
    await fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const paletteInput = await screen.findByPlaceholderText(/输入视图名称或操作指令/);
    expect(screen.getByRole("dialog", { name: "快捷命令面板" }).parentElement?.parentElement).toBe(
      document.body,
    );
    await fireEvent.keyDown(paletteInput, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "快捷命令面板" })).not.toBeInTheDocument();

    // Settings icon opens SettingsSheet drawer -> theme/locale at top + relay switch + stop managed node
    await fireEvent.click(screen.getByRole("button", { name: "节点设置" }));
    expect(await screen.findByRole("dialog", { name: "节点设置" })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "深色" }));
    expect(document.documentElement.dataset.theme).toBe("dark");
    await fireEvent.click(screen.getByRole("button", { name: "浅色" }));
    expect(document.documentElement.dataset.theme).toBe("light");

    await fireEvent.click(screen.getByRole("radio", { name: /跨设备公网中继/ }));
    const relayInput = screen.getByPlaceholderText("wss://relay.example.com");
    await fireEvent.input(relayInput, { target: { value: "wss://relay.v060.example" } });
    const passInput = screen.getByPlaceholderText(/输入本机密钥口令/);
    await fireEvent.input(passInput, { target: { value: "node-pass-060" } });
    await fireEvent.click(screen.getByRole("button", { name: "应用并重启节点" }));

    await waitFor(() => {
      expect(mockTauri.calls).toContainEqual({
        cmd: "unlock_and_start_node",
        args: {
          passphrase: "node-pass-060",
          relayUrl: "wss://relay.v060.example",
          allowInsecureLoopback: false,
          relayMode: "cross_device",
        },
      });
    });

    // Stop managed node -> transitions straight to Unlock view
    await fireEvent.click(screen.getByRole("button", { name: "停止托管节点" }));
    expect(await screen.findByRole("heading", { name: "解锁并启动本机节点" })).toBeInTheDocument();
  });

  it("supports zero-CLI 2-step onboarding and unlock-time relay switching", async () => {
    const onSetupAndStart = vi
      .fn()
      .mockRejectedValueOnce(new Error("中继地址格式无效"))
      .mockResolvedValueOnce(undefined);
    const onUnlockAndStart = vi.fn().mockResolvedValue(undefined);

    const { unmount } = render(OnboardingView, {
      props: {
        bootstrap: makeBootstrap({ stage: "needs_setup", initialized: false, managed_running: false }),
        theme: "light",
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onToggleTheme: () => {},
        onToggleLocale: () => {},
        onSetupAndStart,
        onUnlockAndStart,
      },
    });

    expect(screen.getByText("欢迎使用 A2A-Link")).toBeInTheDocument();
    const passInput = screen.getByPlaceholderText("至少 8 位字符，用于加密本地私钥") as HTMLInputElement;
    const confirmInput = screen.getByPlaceholderText("再次输入密钥口令") as HTMLInputElement;
    await fireEvent.input(passInput, { target: { value: "retry-pass-987" } });
    await fireEvent.input(confirmInput, { target: { value: "retry-pass-987" } });
    await fireEvent.click(screen.getByRole("button", { name: /下一步/ }));

    expect(await screen.findByText("本机快速中继")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("radio", { name: /跨设备公网中继/ }));
    const relayInput = screen.getByPlaceholderText("wss://relay.example.com");
    await fireEvent.input(relayInput, { target: { value: "bad-url" } });
    await fireEvent.click(screen.getByRole("button", { name: "初始化并启动节点" }));
    expect(await screen.findByText("中继地址格式无效")).toBeInTheDocument();

    await fireEvent.input(relayInput, { target: { value: "wss://relay.example.com" } });
    await fireEvent.click(screen.getByRole("button", { name: "初始化并启动节点" }));
    await waitFor(() => {
      expect(onSetupAndStart).toHaveBeenCalledTimes(2);
    });
    expect(onSetupAndStart.mock.calls[1][0]).toEqual({
      org: "org-studio-pc",
      principal: "BIGBOX",
      mode: "cross_device",
      relayUrl: "wss://relay.example.com",
      allowInsecureLoopback: false,
      passphrase: "retry-pass-987",
    });

    unmount();

    render(OnboardingView, {
      props: {
        bootstrap: makeBootstrap({
          stage: "needs_unlock",
          initialized: true,
          managed_running: false,
          managed_relay_running: false,
          configured_relay_url: "ws://127.0.0.1:9000",
        }),
        theme: "light",
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onToggleTheme: () => {},
        onToggleLocale: () => {},
        onSetupAndStart,
        onUnlockAndStart,
      },
    });

    await fireEvent.click(screen.getByRole("button", { name: "切换中继模式" }));
    await fireEvent.click(screen.getByRole("radio", { name: /跨设备公网中继/ }));
    const unlockRelayInput = screen.getByPlaceholderText("wss://relay.example.com");
    await fireEvent.input(unlockRelayInput, { target: { value: "wss://remote.example.com" } });

    const unlockPass = screen.getByPlaceholderText(/输入本机密钥口令/) as HTMLInputElement;
    await fireEvent.input(unlockPass, { target: { value: "unlock-pass-456" } });
    await fireEvent.click(screen.getByRole("button", { name: "解锁并启动本机节点" }));

    expect(onUnlockAndStart).toHaveBeenCalledWith(
      "unlock-pass-456",
      "wss://remote.example.com",
      false,
      "cross_device",
    );
    expect(unlockPass.value).toBe("");
  });

  it("layers SettingsSheet: blocks managed restart on external live node, removes raw MCP JSON toggle, and folds advanced connect by default", async () => {
    const onCopyText = vi.fn().mockResolvedValue(true);

    render(SettingsSheet, {
      props: {
        open: true,
        status: makeLiveStatus("wss://relay.example.com"),
        theme: "light",
        locale: "zh-CN",
        autostart: false,
        minimizeToTray: true,
        bootstrap: makeBootstrap({
          stage: "live",
          managed_running: false,
          managed_relay_running: false,
          configured_relay_url: "wss://relay.example.com",
          allow_insecure_loopback: false,
        }),
        m: getMessages("zh-CN"),
        onClose: () => {},
        onProbeLocal: async () => true,
        onConnectManual: async () => {},
        onStopManagedNode: async () => {},
        onUnlockOrRestartNode: async () => {},
        onCopyText,
        onSetTheme: () => {},
        onSetLocale: () => {},
        onToggleMinimizeToTray: async () => {},
        onToggleAutostart: async () => {},
      },
    });

    expect(screen.getByText("/opt/A2A-Link/a2a-mcp")).toBeInTheDocument();
    expect(screen.getByText(/请先停止当前外部运行的 a2a-node 进程/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "应用并重启节点" })).not.toBeInTheDocument();

    expect(screen.queryByRole("button", { name: "查看原始 MCP JSON" })).not.toBeInTheDocument();
    expect(screen.queryByText(/"mcpServers"/)).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText(/粘贴 control-api.json/)).not.toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "复制 JSON 配置" }));
    expect(onCopyText).toHaveBeenCalledWith(
      '{"mcpServers":{"a2a-link":{"command":"/opt/A2A-Link/a2a-mcp"}}}',
    );

    await fireEvent.click(screen.getByRole("button", { name: "Codex TOML" }));
    await fireEvent.click(screen.getByRole("button", { name: "复制 Codex TOML" }));
    expect(onCopyText).toHaveBeenLastCalledWith(
      expect.stringContaining("[mcp_servers.a2a-link]"),
    );

    await fireEvent.click(screen.getByRole("button", { name: "手动控制面连接（开发者）" }));
    expect(screen.getByPlaceholderText(/粘贴 control-api.json/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "探测节点" })).toBeInTheDocument();
  });

  it("supports Tooltip warmup delay (320ms), 0ms instant switching in grace period, keyboard focus, and Escape close on TopNav", async () => {
    vi.useFakeTimers();

    render(TopNav, {
      props: {
        active: "overview",
        nodeLabel: "BIGBOX",
        connected: true,
        sseState: "connected",
        killActive: false,
        busyKill: false,
        pendingCount: 0,
        settingsOpen: false,
        relayUrl: "ws://127.0.0.1:9000",
        managedRelayRunning: true,
        m: getMessages("zh-CN"),
        onSelect: () => {},
        onOpenCommand: () => {},
        onRefresh: () => {},
        onOpenSettings: () => {},
        onToggleKill: () => {},
      },
    });

    const cmdBtn = screen.getByRole("button", { name: "打开快捷命令面板" });
    const refreshBtn = screen.getByRole("button", { name: "刷新数据" });
    const killBtn = screen.getByRole("button", { name: "暂停" });

    await fireEvent.mouseEnter(cmdBtn.parentElement!);
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(TOOLTIP_OPEN_DELAY_MS - 20);
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(25);
    const firstTooltip = screen.getByRole("tooltip");
    expect(firstTooltip).toHaveTextContent(/打开快捷命令面板/);
    expect(firstTooltip.parentElement).toBe(document.body);
    expect(cmdBtn.getAttribute("aria-describedby")).toBe(firstTooltip.id);

    await fireEvent.mouseLeave(cmdBtn.parentElement!);
    expect(cmdBtn.hasAttribute("aria-describedby")).toBe(false);
    await fireEvent.mouseEnter(refreshBtn.parentElement!);
    const secondTooltip = screen.getByRole("tooltip");
    expect(secondTooltip).toHaveTextContent("刷新数据");
    expect(refreshBtn.getAttribute("aria-describedby")).toBe(secondTooltip.id);

    await fireEvent.mouseLeave(refreshBtn.parentElement!);
    await vi.advanceTimersByTimeAsync(TOOLTIP_WARM_GRACE_MS - 50);
    await fireEvent.mouseEnter(killBtn.parentElement!);
    expect(screen.getByRole("tooltip")).toHaveTextContent(/立即暂停节点/);

    await fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    await fireEvent.keyDown(window, { key: "Tab" });
    await fireEvent.focusIn(cmdBtn);
    expect(screen.getByRole("tooltip")).toHaveTextContent(/打开快捷命令面板/);
  });

  it("pauses toast countdown on hover and resumes for the remaining duration on mouse leave", async () => {
    vi.useFakeTimers();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockTauri.status = makeLiveStatus("ws://127.0.0.1:9000");
    mockTauri.bootstrap = makeBootstrap();

    render(App);

    const toastEl = await screen.findByRole("status");
    expect(toastEl).toHaveTextContent("已连接本机安全节点");

    await vi.advanceTimersByTimeAsync(2000);
    await fireEvent.mouseEnter(toastEl);
    expect(toastEl).toHaveClass("paused");

    await vi.advanceTimersByTimeAsync(3000);
    expect(screen.getByRole("status")).toHaveTextContent("已连接本机安全节点");

    await fireEvent.mouseLeave(toastEl);
    expect(toastEl).not.toHaveClass("paused");
    await vi.advanceTimersByTimeAsync(1000);
    expect(screen.getByRole("status")).toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(500);
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("preserves AuditDetail newline after error_code, localized peer capability separator, keyboard-focusable chain badge, and clean CSS fill modes", async () => {
    const { unmount } = render(AuditWorkspace, {
      props: {
        audit: {
          verified: true,
          total_events: 1,
          events: [
            {
              sequence: 42,
              event: {
                event_name: "policy.decision_recorded",
                occurred_at: new Date().toISOString(),
                actor: { org_id: "org:peer-alpha" },
                trace_id: "trace-42",
              },
              receipt: {
                task_state: "failed",
                error_code: "PolicyDenied",
              },
            },
          ],
        },
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onReload: async () => {},
      },
    });

    const chainBadge = screen.getByText("防篡改哈希链已校验").closest(".chain-state");
    expect(chainBadge).toHaveAttribute("tabindex", "0");

    await fireEvent.click(screen.getByRole("button", { name: /访问安全检查已拦截/ }));
    await fireEvent.click(screen.getByRole("button", { name: "查看开发者原始字段" }));
    const pre = screen.getByText(/error_code: PolicyDenied/).closest("pre");
    expect(pre?.textContent).toMatch(/error_code: PolicyDenied\nactor_org:\s+org:peer-alpha/);
    unmount();

    const peer: TrustedPeer = {
      org_id: "org:peer-alpha",
      principal_id: "bob",
      online: true,
      surface_descriptor: { descriptor_id: "sd1" },
      agent_surface: { selected_agents: ["codex"] },
    };

    const { container, unmount: unmountAccess } = render(AccessWorkspace, {
      props: {
        peers: [peer],
        pairings: [],
        agents: { agents: [] },
        surfaces: { surface_roots: [], worker_available: true },
        compute: { configured: false, active_on_node: false, jobs: [] },
        pairModalOpen: true,
        locale: "en",
        m: getMessages("en"),
        onOpenPairModal: () => {},
        onClosePairModal: () => {},
        onRevokePeer: async () => {},
        onCreatePairing: async () => ({
          pairing_id: "p",
          code: "c",
          expires_at: new Date().toISOString(),
        }),
        onAcceptPairing: async () => ({ peer_org_id: "org:x", kind: "k" }),
        onRevokePairing: async () => {},
        onSaveAgents: async () => {},
        onSaveSurfaces: async () => {},
      },
    });

    expect(screen.getByText("Read-only folders, Agents (1)")).toBeInTheDocument();
    const pairDialog = screen.getByRole("dialog", { name: "Pair new device" });
    expect(pairDialog.parentElement?.parentElement).toBe(document.body);
    expect(container.querySelector(".modal-backdrop")).toBeNull();
    unmountAccess();
    expect(document.body.querySelector(".modal-backdrop")).toBeNull();

    // Spatial architecture & motion safety invariants (no legacy 2-col split or rigid inspector wall)
    for (const src of [appSvelteRaw, overviewSvelteRaw, accessSvelteRaw, auditSvelteRaw]) {
      expect(src).not.toContain("workspace-split");
      expect(src).not.toContain("workspace-inspector");
    }

    const stageViewRule = appSvelteRaw.match(/\.stage-view\s*\{[^}]*\}/)?.[0] ?? "";
    expect(stageViewRule).toContain("backwards");
    expect(stageViewRule).not.toMatch(/\b(both|forwards)\b/);

    const detailSheetRule = detailSheetRaw.match(/\.detail-sheet\s*\{[^}]*\}/)?.[0] ?? "";
    expect(detailSheetRule).toContain("backwards");
    expect(detailSheetRule).not.toMatch(/\b(both|forwards)\b/);

    const sseRowRule = auditSvelteRaw.match(/\.audit-row\.row-sse-new\s*\{[^}]*\}/)?.[0] ?? "";
    expect(sseRowRule).toContain("sse-row-enter 220ms var(--ease-out-quint) backwards");
    expect(sseRowRule).toContain("sse-hairline-fade 900ms var(--ease-out-quart);");

    // Zero-jitter scrollbar-gutter: stable across all 6 scroll containers + no raw MCP toggle
    for (const src of [
      overviewSvelteRaw,
      accessSvelteRaw,
      auditSvelteRaw,
      detailSheetRaw,
      onboardingSvelteRaw,
      commandPaletteRaw,
    ]) {
      expect(src).toContain("scrollbar-gutter: stable;");
    }
    expect(settingsSheetRaw).not.toContain("settingsMcpShowConfig");

    // v0.6.2 regression guards: Tooltip non-shrinking default + Overview agent-tile rigid truncation
    const tooltipAnchorRule = tooltipSvelteRaw.match(/\.tooltip-anchor\s*\{[^}]*\}/)?.[0] ?? "";
    expect(tooltipAnchorRule).toMatch(/flex:\s*none|flex-shrink:\s*0/);
    const tooltipShrinkRule =
      tooltipSvelteRaw.match(/\.tooltip-anchor\.shrink\s*\{[^}]*\}/)?.[0] ?? "";
    expect(tooltipShrinkRule).toContain("min-width: 0");

    const agentTileRule = overviewSvelteRaw.match(/\.agent-tile\s*\{[^}]*\}/)?.[0] ?? "";
    expect(agentTileRule).toContain("min-width: 0;");
    expect(agentTileRule).toContain("overflow: hidden;");

    const agentTileTopRule = overviewSvelteRaw.match(/\.agent-tile-top\s*\{[^}]*\}/)?.[0] ?? "";
    expect(agentTileTopRule).toContain("display: grid;");
    expect(agentTileTopRule).toContain("grid-template-columns: minmax(0, 1fr) auto;");

    const agentInfoRule = accessSvelteRaw.match(/\.agent-info\s*\{[^}]*\}/)?.[0] ?? "";
    expect(agentInfoRule).toContain("flex: 1;");
    expect(agentInfoRule).toContain("min-width: 0;");
  });

  it("formats agent versions cleanly without duplicate v prefixes across Overview and Access", () => {
    expect(formatAgentVersion("2.1.302 (Claude Code)")).toBe("v2.1.302 (Claude Code)");
    expect(formatAgentVersion("opencode v2.6.7")).toBe("opencode v2.6.7");
    expect(formatAgentVersion("v1.2.3")).toBe("v1.2.3");
    expect(formatAgentVersion("  0.12.0-beta.1  ")).toBe("v0.12.0-beta.1");
    expect(formatAgentVersion("V2.0.0")).toBe("V2.0.0");
    expect(formatAgentVersion("   ")).toBe("");
    expect(formatAgentVersion(undefined)).toBe("");
  });

  it("scales Overview topology across 0, 1-4, and 5+ devices with direct pairing, peer DetailSheet, Fleet Matrix search/filter, and cross-card hover linkage", async () => {
    const onOpenPairModal = vi.fn();
    const onRevokePeer = vi.fn().mockResolvedValue(undefined);
    const onSaveAgents = vi.fn().mockResolvedValue(undefined);
    const onReloadAudit = vi.fn().mockResolvedValue(undefined);

    const baseProps = {
      status: makeLiveStatus("wss://relay.example.com"),
      nodeLabel: "BIGBOX",
      approvals: [],
      approvalSyncedAtMs: Date.now(),
      agents: {
        agents: [
          {
            id: "codex",
            display_name: "Codex CLI",
            installed: true,
            selected: true,
            default: true,
          },
        ],
        allowed_workdir: "/tmp/work",
        default_agent: "codex",
      },
      surfaces: {
        surface_roots: ["/tmp/docs", "/tmp/Desktop", "/tmp/notes", "/tmp/archive", "/tmp/media"],
        worker_available: true,
      },
      compute: {
        configured: true,
        active_on_node: true,
        jobs: [
          {
            id: "whisper-local",
            device: "cuda:0",
            device_label: "RTX-4090",
            approval_policy: "require_approval",
            ready: true,
            timeout_ms: 30_000,
            max_output_bytes: 65_536,
            params: [{ name: "input_clip", param_type: "string", required: true }],
          },
        ],
      },
      audit: {
        verified: true,
        total_events: 1,
        events: [
          {
            sequence: 7,
            event: {
              event_name: "cap.invoke.succeeded",
              occurred_at: new Date().toISOString(),
              actor: { org_id: "org:peer-1", principal_id: "mac-studio" },
            },
          },
        ],
      },
      auditPulseSeq: 0,
      sseState: "connected" as const,
      relayUrl: "wss://relay.example.com",
      managedRelayRunning: false,
      configuredRelayMode: "cross_device" as StartupMode,
      locale: "zh-CN" as const,
      busyKill: false,
      shortcutsDisabled: false,
      m: getMessages("zh-CN"),
      onDecide: async () => {},
      onDismissExpired: () => {},
      onResumeNode: async () => {},
      onReloadAudit,
      onSaveAgents,
      onRevokePeer,
      onOpenPairModal,
      onOpenAccess: () => {},
      onOpenAudit: () => {},
    };

    // Tier 0: 0 peers -> dashed placeholder opens pairing directly + default modular cards render real data
    const { container: c0, unmount: unmountZero } = render(OverviewWorkspace, {
      props: { ...baseProps, peers: [] },
    });
    const emptyNode = screen.getByTestId("topo-empty-node");
    await fireEvent.click(emptyNode);
    await fireEvent.click(screen.getByTestId("topo-pair-btn"));
    expect(onOpenPairModal).toHaveBeenCalledTimes(2);

    // Default 4 cards render: agents-deck, activity-pulse, boundary-bay, peers-dock
    const agentsCard = c0.querySelector('[data-card-id="agents-deck"]') as HTMLElement;
    const pulseCard = c0.querySelector('[data-card-id="activity-pulse"]') as HTMLElement;
    const boundaryCard = c0.querySelector('[data-card-id="boundary-bay"]') as HTMLElement;
    expect(agentsCard).not.toBeNull();
    expect(pulseCard).not.toBeNull();
    expect(boundaryCard).not.toBeNull();
    expect(c0.querySelector('[data-card-id="peers-dock"]')).not.toBeNull();
    expect(c0.querySelector('[data-card-id="node-telemetry"]')).toBeNull();

    expect(within(boundaryCard).getByText("docs")).toBeInTheDocument();
    expect(within(boundaryCard).getByText("Desktop")).toBeInTheDocument();
    expect(within(boundaryCard).getByText("notes")).toBeInTheDocument();
    expect(within(boundaryCard).getByText("archive")).toBeInTheDocument();
    expect(within(boundaryCard).getByText("+1")).toBeInTheDocument();

    // Clicking compute template capsule in boundary-bay opens Compute DetailSheet
    await fireEvent.click(within(boundaryCard).getByRole("button", { name: /whisper-local/ }));
    expect(await screen.findByRole("dialog", { name: "计算模板详单" })).toBeInTheDocument();
    await fireEvent.keyDown(window, { key: "Escape" });

    // Agent tile switch hot-reloads
    await fireEvent.click(within(agentsCard).getByRole("switch", { name: "Codex CLI" }));
    expect(onSaveAgents).toHaveBeenCalledWith([], "", "/tmp/work");

    // Pulse card opens Audit DetailSheet
    await fireEvent.click(within(pulseCard).getByRole("button", { name: /完成授权能力调用/ }));
    expect(await screen.findByRole("dialog", { name: "审计详单" })).toBeInTheDocument();
    await fireEvent.keyDown(window, { key: "Escape" });
    unmountZero();

    // Tier 1: 3 peers -> 3 independent nodes, hover highlights path & dims siblings, peers-dock hover syncs topology, click opens Peer DetailSheet
    const threePeers: TrustedPeer[] = [
      {
        org_id: "org:mac-1",
        principal_id: "MacBook-Pro",
        online: true,
        surface_descriptor: { id: "s1" },
      },
      {
        org_id: "org:linux-2",
        principal_id: "Ubuntu-Rig",
        online: true,
        agent_surface: { selected_agents: ["codex", "claude"] },
      },
      {
        org_id: "org:win-3",
        principal_id: "Surface-Lab",
        online: false,
      },
    ];
    const { container: c3, unmount: unmountThree } = render(OverviewWorkspace, {
      props: { ...baseProps, peers: threePeers },
    });
    const peerNodes = screen.getAllByTestId("topo-peer-node");
    expect(peerNodes).toHaveLength(3);
    expect(screen.queryByTestId("topo-cluster-node")).not.toBeInTheDocument();

    await fireEvent.mouseEnter(peerNodes[0]);
    const topoPaths = Array.from(c3.querySelectorAll("path.topo-path"));
    expect(topoPaths[0]).toHaveClass("lit-ok");
    expect(topoPaths[1]).toHaveClass("dimmed");
    expect(topoPaths[2]).toHaveClass("dimmed");
    await fireEvent.mouseLeave(peerNodes[0]);

    // Hovering a peer badge inside peers-dock card also lights up its Bézier path in top topology
    const dockPeerTwo = screen.getByTestId("peer-dock-item-org:linux-2");
    await fireEvent.mouseEnter(dockPeerTwo);
    expect(topoPaths[1]).toHaveClass("lit-ok");
    expect(topoPaths[0]).toHaveClass("dimmed");
    await fireEvent.mouseLeave(dockPeerTwo);

    await fireEvent.click(peerNodes[1]);
    const peerDialog = await screen.findByRole("dialog", { name: "设备详单" });
    expect(within(peerDialog).getByText("Ubuntu-Rig")).toBeInTheDocument();
    await fireEvent.click(within(peerDialog).getByRole("button", { name: "撤销信任" }));
    expect(onRevokePeer).toHaveBeenCalledWith("org:linux-2");
    unmountThree();

    // Tier 2: 6 peers -> locked to 3 online-prioritized nodes + 1 cluster node (+3), Fleet Matrix search & filter
    const sixPeers: TrustedPeer[] = [
      { org_id: "org:off-1", principal_id: "Cold-Archive", online: false },
      { org_id: "org:on-1", principal_id: "Alpha-GPU", online: true },
      { org_id: "org:on-2", principal_id: "Beta-Mac", online: true },
      { org_id: "org:off-2", principal_id: "Delta-NAS", online: false },
      { org_id: "org:on-3", principal_id: "Gamma-Node", online: true },
      { org_id: "org:on-4", principal_id: "Epsilon-Edge", online: true },
    ];
    render(OverviewWorkspace, {
      props: { ...baseProps, peers: sixPeers },
    });
    const topNodes = screen.getAllByTestId("topo-peer-node");
    expect(topNodes).toHaveLength(3);
    expect(topNodes[0]).toHaveTextContent("Alpha-GPU");
    expect(topNodes[1]).toHaveTextContent("Beta-Mac");
    expect(topNodes[2]).toHaveTextContent("Gamma-Node");

    const clusterNode = screen.getByTestId("topo-cluster-node");
    expect(clusterNode).toHaveTextContent("+3 台其他设备");
    await fireEvent.click(clusterNode);

    const fleetMatrix = screen.getByTestId("fleet-matrix");
    const searchInput = within(fleetMatrix).getByPlaceholderText(/搜索设备名称或标识/);
    await fireEvent.input(searchInput, { target: { value: "Epsilon" } });
    expect(within(fleetMatrix).getByText("Epsilon-Edge")).toBeInTheDocument();
    expect(within(fleetMatrix).queryByText("Cold-Archive")).not.toBeInTheDocument();

    await fireEvent.input(searchInput, { target: { value: "" } });
    await fireEvent.click(within(fleetMatrix).getByRole("button", { name: /^在线/ }));
    expect(within(fleetMatrix).queryByText("Cold-Archive")).not.toBeInTheDocument();
    expect(within(fleetMatrix).getByText("Epsilon-Edge")).toBeInTheDocument();

    await fireEvent.click(within(fleetMatrix).getByRole("button", { name: /Epsilon-Edge/ }));
    const fleetPeerDialog = await screen.findByRole("dialog", { name: "设备详单" });
    expect(within(fleetPeerDialog).getByText("Epsilon-Edge")).toBeInTheDocument();
  });

  it("supports Modular Spatial Card Deck: 7-card registry, customize visibility/span/reorder/reset, and localStorage persistence with whitelist validation", async () => {
    expect(OVERVIEW_CARD_REGISTRY).toHaveLength(7);

    // Corrupted / unknown card IDs in localStorage are safely stripped and missing defaults appended
    const sanitized = sanitizeCardLayout([
      { id: "unknown-malicious-card", visible: true, span: "wide" },
      { id: "activity-pulse", visible: true, span: "invalid-span" },
      { id: "activity-pulse", visible: false, span: "wide" },
    ]);
    expect(sanitized.map((c) => c.id)).toEqual([
      "activity-pulse",
      "agents-deck",
      "boundary-bay",
      "peers-dock",
      "knock-doorbell",
      "async-transfers",
      "node-telemetry",
    ]);
    expect(sanitized[0].span).toBe("compact");

    const onReloadAudit = vi.fn().mockResolvedValue(undefined);
    const props = {
      status: makeLiveStatus("wss://relay.example.com"),
      nodeLabel: "BIGBOX",
      approvals: [],
      approvalSyncedAtMs: Date.now(),
      peers: [],
      agents: { agents: [] },
      surfaces: { surface_roots: ["/tmp/docs"], worker_available: true },
      compute: { configured: false, active_on_node: false, jobs: [] },
      audit: { verified: true, total_events: 12, events: [] },
      auditPulseSeq: 0,
      sseState: "connected" as const,
      relayUrl: "wss://relay.example.com",
      managedRelayRunning: false,
      configuredRelayMode: "cross_device" as StartupMode,
      locale: "zh-CN" as const,
      busyKill: false,
      shortcutsDisabled: false,
      m: getMessages("zh-CN"),
      onDecide: async () => {},
      onDismissExpired: () => {},
      onResumeNode: async () => {},
      onReloadAudit,
      onSaveAgents: async () => {},
      onRevokePeer: async () => {},
      onOpenPairModal: () => {},
      onOpenAccess: () => {},
      onOpenAudit: () => {},
    };

    const { container, unmount } = render(OverviewWorkspace, { props });

    // Default renders 4 visible cards in registry order
    const getCardIds = (root: HTMLElement) =>
      Array.from(root.querySelectorAll<HTMLElement>("[data-card-id]")).map(
        (el) => el.dataset.cardId,
      );
    expect(getCardIds(container)).toEqual([
      "agents-deck",
      "activity-pulse",
      "boundary-bay",
      "peers-dock",
    ]);

    // Enter customize mode -> add 5th card (node-telemetry)
    await fireEvent.click(screen.getByTestId("deck-customize-btn"));
    await fireEvent.click(screen.getByTestId("library-toggle-node-telemetry"));
    expect(getCardIds(container)).toContain("node-telemetry");

    // Toggle span of node-telemetry from compact (span 6) to wide (span 12)
    const telemetryCard = container.querySelector('[data-card-id="node-telemetry"]') as HTMLElement;
    expect(telemetryCard.dataset.cardSpan).toBe("compact");
    await fireEvent.click(screen.getByRole("button", { name: "切换尺寸 防篡改链与节点仪表" }));
    expect(telemetryCard.dataset.cardSpan).toBe("wide");

    // Move activity-pulse earlier (swap with agents-deck)
    await fireEvent.click(screen.getByRole("button", { name: "前移 实时安全脉搏" }));
    expect(getCardIds(container).slice(0, 2)).toEqual(["activity-pulse", "agents-deck"]);

    // Hide boundary-bay
    await fireEvent.click(screen.getByRole("button", { name: "隐藏卡片 共享边界与受控算力" }));
    expect(getCardIds(container)).not.toContain("boundary-bay");

    // Finish editing & verify localStorage persistence across remount
    await fireEvent.click(screen.getByTestId("deck-done-btn"));
    expect(window.localStorage.getItem(OVERVIEW_CARDS_STORAGE_KEY)).toBeTruthy();
    unmount();

    const { container: remounted, unmount: unmount2 } = render(OverviewWorkspace, { props });
    expect(getCardIds(remounted)).toEqual([
      "activity-pulse",
      "agents-deck",
      "peers-dock",
      "node-telemetry",
    ]);
    const restoredTelemetry = remounted.querySelector(
      '[data-card-id="node-telemetry"]',
    ) as HTMLElement;
    expect(restoredTelemetry.dataset.cardSpan).toBe("wide");
    expect(within(restoredTelemetry).getByText("12")).toBeInTheDocument();
    await fireEvent.click(within(restoredTelemetry).getByRole("button", { name: "重新校验" }));
    expect(onReloadAudit).toHaveBeenCalledTimes(1);

    // One-click reset restores default 4 cards and clears localStorage
    await fireEvent.click(screen.getByTestId("deck-customize-btn"));
    await fireEvent.click(screen.getByTestId("deck-reset-btn"));
    expect(getCardIds(remounted)).toEqual([
      "agents-deck",
      "activity-pulse",
      "boundary-bay",
      "peers-dock",
    ]);
    expect(window.localStorage.getItem(OVERVIEW_CARDS_STORAGE_KEY)).toBeNull();
    unmount2();
  });

  it("enforces exclusive top-most Escape dismissal for stacked overlays and normalizes numeric quotaDirty comparison", async () => {
    // P2-1: SettingsSheet (z=55) + CommandPalette (z=65) -> first Escape closes ONLY CommandPalette
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockTauri.status = makeLiveStatus("ws://127.0.0.1:9000");
    mockTauri.bootstrap = makeBootstrap();

    const { unmount } = render(App);
    expect(await screen.findByRole("heading", { name: "总览" })).toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "节点设置" }));
    expect(await screen.findByRole("dialog", { name: "节点设置" })).toBeInTheDocument();

    await fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(await screen.findByRole("dialog", { name: "快捷命令面板" })).toBeInTheDocument();

    // First Escape closes only CommandPalette; SettingsSheet remains open
    await fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "快捷命令面板" })).not.toBeInTheDocument();
    expect(screen.getByRole("dialog", { name: "节点设置" })).toBeInTheDocument();

    // Second Escape closes SettingsSheet
    await fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog", { name: "节点设置" })).not.toBeInTheDocument();
    unmount();

    // P2-2: AccessWorkspace numeric <input type="number"> quotaDirty returns to false when reverted to original number
    render(AccessWorkspace, {
      props: {
        peers: [],
        pairings: [],
        agents: { agents: [] },
        surfaces: {
          surface_roots: ["/tmp/docs"],
          max_output_bytes: 262144,
          timeout_ms: 15000,
          worker_available: true,
        },
        compute: { configured: false, active_on_node: false, jobs: [] },
        pairModalOpen: false,
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onOpenPairModal: () => {},
        onClosePairModal: () => {},
        onRevokePeer: async () => {},
        onCreatePairing: async () => ({
          pairing_id: "p",
          code: "c",
          expires_at: new Date().toISOString(),
        }),
        onAcceptPairing: async () => ({ peer_org_id: "org:x", kind: "k" }),
        onRevokePairing: async () => {},
        onSaveAgents: async () => {},
        onSaveSurfaces: async () => {},
      },
    });

    await fireEvent.click(screen.getByRole("button", { name: "配额与超时高级设置" }));
    const maxBytesInput = screen.getByLabelText("单次输出上限（字节）") as HTMLInputElement;
    expect(screen.queryByText("有未保存更改")).not.toBeInTheDocument();

    await fireEvent.input(maxBytesInput, { target: { value: "131072" } });
    expect(await screen.findByText("有未保存更改")).toBeInTheDocument();

    await fireEvent.input(maxBytesInput, { target: { value: "262144" } });
    await waitFor(() => {
      expect(screen.queryByText("有未保存更改")).not.toBeInTheDocument();
    });
  });

  it("silences pointer sheen and magnetic pull completely when prefers-reduced-motion is active", () => {
    const origMatchMedia = window.matchMedia;
    window.matchMedia = vi.fn().mockImplementation((q: string) => ({
      matches: q.includes("prefers-reduced-motion"),
      media: q,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }));

    try {
      const el = document.createElement("div");
      el.getBoundingClientRect = () =>
        ({ left: 0, top: 0, width: 200, height: 100, right: 200, bottom: 100, x: 0, y: 0, toJSON: () => ({}) }) as DOMRect;
      document.body.appendChild(el);

      const cleanupSurface = pointerSurface(el);
      const cleanupMagnetic = magneticPull(el);
      el.dispatchEvent(new MouseEvent("pointermove", { clientX: 150, clientY: 50 }));

      expect(el.getAttribute("data-pointer-hover")).toBeNull();
      expect(el.getAttribute("data-magnetic-active")).toBeNull();
      expect(el.style.getPropertyValue("--mx")).toBe("");

      cleanupSurface();
      cleanupMagnetic();
      el.remove();
    } finally {
      window.matchMedia = origMatchMedia;
    }
  });
});

describe("A2A-Link Desktop v0.7.0 Three-Circle Trust, Doorbell, Controlled Agents, Sealed Drop & Trace Correlation", () => {
  it("localizes all v0.7.0 audit events in zh-CN & en, formats bytes/speed, and filters AuditWorkspace by trace_id", async () => {
    const v070Events = [
      "knock.received",
      "knock.accepted",
      "knock.rejected",
      "knock.blocked",
      "peer.policy_updated",
      "egress.blocked",
      "drop.created",
      "drop.uploaded",
      "drop.claimed",
      "drop.deleted",
      "transfer.started",
      "transfer.completed",
      "job.started",
      "job.completed",
      "job.cancelled",
      "job.failed",
    ];
    for (const eventName of v070Events) {
      const zh = humanizeAuditRow(
        { sequence: 1, event: { event_name: eventName, occurred_at: new Date().toISOString() } },
        "zh-CN",
      );
      const en = humanizeAuditRow(
        { sequence: 1, event: { event_name: eventName, occurred_at: new Date().toISOString() } },
        "en",
      );
      expect(zh.title).not.toContain(eventName);
      expect(en.title).not.toContain(eventName);
      expect(zh.description.length).toBeGreaterThan(4);
      expect(en.description.length).toBeGreaterThan(4);
    }

    expect(formatBytes(1_536)).toBe("1.5 KB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.0 MB");
    expect(formatSpeed(2_097_152)).toBe("2.0 MB/s");

    render(AuditWorkspace, {
      props: {
        audit: {
          verified: true,
          total_events: 2,
          events: [
            {
              sequence: 10,
              event: {
                event_name: "transfer.completed",
                occurred_at: new Date().toISOString(),
                actor: { org_id: "org:node-b" },
                trace_id: "trace-multihop-777",
              },
            },
            {
              sequence: 11,
              event: {
                event_name: "egress.blocked",
                occurred_at: new Date().toISOString(),
                actor: { org_id: "org:node-a" },
                trace_id: "trace-other-111",
              },
              receipt: { task_state: "failed", error_code: "PolicyDenied" },
            },
          ],
        },
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onReload: async () => {},
      },
    });

    // Open event #10 and click correlate trace_id
    await fireEvent.click(screen.getByRole("button", { name: /完成跨节点高速传输/ }));
    await fireEvent.click(screen.getByTestId("audit-trace-link-btn"));
    expect(screen.getByText(/trace-multihop-777/)).toBeInTheDocument();
    expect(screen.queryByText(/出站代理拦截非法网络访问/)).not.toBeInTheDocument();

    // Clear trace filter -> both events reappear
    await fireEvent.click(screen.getByRole("button", { name: /清除链路过滤/ }));
    expect(screen.getByText(/出站代理拦截非法网络访问/)).toBeInTheDocument();
  });

  it("supports 3-circle peer filter, live Per-Peer ACL editor, Scoped Friend Invite wizard, Doorbell 4-way actions, and v0.7.0 surface configs", async () => {
    const onUpdatePeerPolicy = vi.fn().mockResolvedValue(undefined);
    const onCreatePairing = vi.fn().mockResolvedValue({
      pairing_id: "pair_scoped_1",
      code: "a2a-pair-v1.scoped.1",
      expires_at: new Date(Date.now() + 300_000).toISOString(),
    });
    const onSaveDoorbell = vi.fn().mockResolvedValue(undefined);
    const onSaveControlledAgents = vi.fn().mockResolvedValue(undefined);
    const onSaveTransfer = vi.fn().mockResolvedValue(undefined);
    const onSaveStorageDrop = vi.fn().mockResolvedValue(undefined);

    const peers: TrustedPeer[] = [
      {
        org_id: "org:self-mac",
        principal_id: "My-MacBook",
        online: true,
        metadata: { circle: "self_device" },
      },
      {
        org_id: "org:friend-bob",
        principal_id: "Bob-Node",
        online: true,
        metadata: {
          circle: "friend",
          policy: {
            allowed_surface_kinds: ["data", "transfer"],
            allowed_surface_ids: [],
            approval_mode: "always_ask",
          },
        },
      },
      {
        org_id: "org:guest-stranger",
        principal_id: "Guest-OneShot",
        online: true,
        metadata: {
          circle: "guest",
          policy: {
            allowed_surface_kinds: ["data"],
            allowed_surface_ids: [],
            approval_mode: "always_ask",
            max_calls: 1,
            used_calls: 0,
          },
        },
      },
    ];

    render(AccessWorkspace, {
      props: {
        peers,
        pairings: [],
        agents: { agents: [] },
        surfaces: { surface_roots: ["/tmp/docs"], worker_available: true },
        compute: { configured: false, active_on_node: false, jobs: [] },
        doorbell: {
          config: {
            version: 1,
            enabled: true,
            cooldown_secs: 60,
            max_pending: 64,
            public_surfaces: [],
          },
          blocked_peers: [],
          public_card: null,
        },
        controlledAgents: {
          profiles: [],
          active_on_node: false,
          egress_proxy_enforced: true,
        },
        transfer: {
          config: {
            version: "0.7.0",
            enabled: false,
            max_bytes: 536_870_912,
            max_concurrent: 2,
            timeout_ms: 120_000,
            default_chunk_size: 1_048_576,
          },
          active_on_node: false,
          engine: "native_http",
        },
        storageDrop: {
          config: {
            version: "0.7.0",
            enabled: false,
            root_dir: "/tmp/a2a-drop",
            max_total_bytes: 1_073_741_824,
            max_slot_bytes: 268_435_456,
            default_ttl_secs: 600,
            listen_addr: "127.0.0.1:0",
          },
          active_on_node: false,
          backend: "local",
          used_bytes: 0,
          slots: [],
        },
        pairModalOpen: false,
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onOpenPairModal: () => {},
        onClosePairModal: () => {},
        onRevokePeer: async () => {},
        onUpdatePeerPolicy,
        onCreatePairing,
        onAcceptPairing: async () => ({ peer_org_id: "org:x", kind: "k" }),
        onRevokePairing: async () => {},
        onSaveAgents: async () => {},
        onSaveSurfaces: async () => {},
        onSaveDoorbell,
        onSaveControlledAgents,
        onSaveTransfer,
        onSaveStorageDrop,
      },
    });

    // Three-circle filter tabs
    const circleTabs = screen.getByTestId("circle-filter-tabs");
    await fireEvent.click(within(circleTabs).getByRole("tab", { name: /^朋友/ }));
    expect(screen.getByText("Bob-Node")).toBeInTheDocument();
    expect(screen.queryByText("My-MacBook")).not.toBeInTheDocument();

    // Click Bob-Node -> opens PeerDetailContent with live ACL editor -> save policy
    await fireEvent.click(screen.getByRole("button", { name: /Bob-Node/ }));
    const peerDialog = await screen.findByRole("dialog", { name: "设备详单" });
    await fireEvent.click(within(peerDialog).getByTestId("peer-acl-save-btn"));
    await waitFor(() => {
      expect(onUpdatePeerPolicy).toHaveBeenCalledWith(
        expect.objectContaining({ org_id: "org:friend-bob", circle: "friend" }),
      );
    });
    await fireEvent.keyDown(window, { key: "Escape" });

    // Controlled agent panel -> add isolated profile with allowlisted domain
    const ctrlPanel = screen.getByTestId("controlled-agents-panel");
    await fireEvent.input(within(ctrlPanel).getByPlaceholderText(/Profile ID/), {
      target: { value: "browser-scrape" },
    });
    await fireEvent.input(within(ctrlPanel).getByPlaceholderText(/隔离工作目录/), {
      target: { value: "/tmp/a2a-work" },
    });
    await fireEvent.input(within(ctrlPanel).getByPlaceholderText(/隔离浏览器 Profile/), {
      target: { value: "/tmp/a2a-iso-profile" },
    });
    await fireEvent.input(within(ctrlPanel).getByPlaceholderText(/允许域名白名单/), {
      target: { value: "api.example.com" },
    });
    await fireEvent.click(within(ctrlPanel).getByTestId("save-controlled-profile-btn"));
    await waitFor(() => {
      expect(onSaveControlledAgents).toHaveBeenCalledWith(
        expect.arrayContaining([
          expect.objectContaining({
            id: "browser-scrape",
            allowed_domains: ["api.example.com"],
          }),
        ]),
      );
    });

    // Transfer & Storage Drop saves
    await fireEvent.click(screen.getByTestId("save-transfer-btn"));
    expect(onSaveTransfer).toHaveBeenCalledTimes(1);
    await fireEvent.click(screen.getByTestId("save-drop-btn"));
    expect(onSaveStorageDrop).toHaveBeenCalledTimes(1);
  });

  it("renders knock-doorbell and async-transfers overview cards and supports 4-way knock actions + job cancellation", async () => {
    const onCancelJob = vi.fn().mockResolvedValue(undefined);
    const onDecideKnock = vi.fn().mockResolvedValue(undefined);

    render(OverviewWorkspace, {
      props: {
        status: makeLiveStatus("wss://relay.example.com"),
        nodeLabel: "BIGBOX",
        approvals: [],
        approvalSyncedAtMs: Date.now(),
        peers: [],
        agents: { agents: [] },
        surfaces: { surface_roots: [], worker_available: true },
        compute: { configured: false, active_on_node: false, jobs: [] },
        audit: { verified: true, total_events: 0, events: [] },
        knocks: [
          {
            knock_id: "knock_ov_1",
            sender_org_id: "org:guest-1",
            sender_key_fingerprint: "SHA256:guest_fp",
            sender_name: "Guest-Bot",
            requested_surface_kind: "storage_drop",
            requested_surface_id: "drop",
            requested_purpose: "sealed drop",
            message: "Drop request",
            received_at: new Date().toISOString(),
          },
        ],
        jobs: [
          {
            job_id: "job_sealed_42",
            trace_id: "trace_sealed_42",
            kind: "transfer",
            state: "running",
            caller_org_id: "org:initiator",
            target_summary: "sealed_drop -> node-c",
            progress: {
              bytes_done: 2 * 1024 * 1024,
              total_bytes: 4 * 1024 * 1024,
              speed_bps: 1024 * 1024,
              stage: "uploading",
            },
            created_at: new Date().toISOString(),
            updated_at: new Date().toISOString(),
          },
        ],
        auditPulseSeq: 0,
        sseState: "connected",
        relayUrl: "wss://relay.example.com",
        managedRelayRunning: false,
        configuredRelayMode: "cross_device",
        locale: "zh-CN",
        busyKill: false,
        shortcutsDisabled: false,
        m: getMessages("zh-CN"),
        onDecide: async () => {},
        onDecideKnock,
        onCancelJob,
        onDismissExpired: () => {},
        onResumeNode: async () => {},
        onReloadAudit: async () => {},
        onSaveAgents: async () => {},
        onRevokePeer: async () => {},
        onOpenPairModal: () => {},
        onOpenAccess: () => {},
        onOpenAudit: () => {},
      },
    });

    // Enable optional knock-doorbell and async-transfers cards
    await fireEvent.click(screen.getByTestId("deck-customize-btn"));
    await fireEvent.click(screen.getByTestId("library-toggle-knock-doorbell"));
    await fireEvent.click(screen.getByTestId("library-toggle-async-transfers"));
    await fireEvent.click(screen.getByTestId("deck-done-btn"));

    expect(screen.getByText("Guest-Bot")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "拉黑" }));
    expect(onDecideKnock).toHaveBeenCalledWith(
      "knock_ov_1",
      "block",
      expect.objectContaining({ knock_id: "knock_ov_1" }),
    );

    expect(screen.getByText("sealed_drop -> node-c")).toBeInTheDocument();
    expect(screen.getByText(/2\.0 MB \/ 4\.0 MB/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "取消" }));
    expect(onCancelJob).toHaveBeenCalledWith("job_sealed_42");
  });
});

// Minimal valid 1x1 transparent PNG (IHDR[13] + IDAT[10] + IEND[0]) for pure chunk tests.
const MINIMAL_1X1_PNG = new Uint8Array([
  137, 80, 78, 71, 13, 10, 26, 10,
  0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 31, 21, 196, 137,
  0, 0, 0, 10, 73, 68, 65, 84, 120, 156, 99, 96, 0, 0, 0, 2, 0, 1, 226, 33, 188, 51,
  0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
]);

describe("A2A-Link Desktop v0.7.1 Particle Globe PNG Pairing, MCP JSON/TOML & GUI Polish", () => {
  it("round-trips compressed pairing payloads in PNG tEXt chunks and rejects corrupted CRC", async () => {
    const payload = {
      v: 1 as const,
      short_code: "482917",
      code: "a2a-pair-v1." + "x".repeat(420),
      relay_url: "wss://relay.example.com/ws",
      org_id: "org-studio-pc",
      expires_at: "2026-12-30T16:00:00Z",
    };

    const embedded = await embedPairingIntoPngBytes(MINIMAL_1X1_PNG, payload);
    const rawChunk = extractPngTextChunk(embedded, PNG_PAIRING_CHUNK_KEYWORD);
    expect(rawChunk).not.toBeNull();
    expect(rawChunk!.startsWith("z1.") || rawChunk!.startsWith("p1.")).toBe(true);

    const decoded = await extractPairingFromPngBytes(embedded);
    expect(decoded).toEqual(payload);
    expect(formatShortCodeDisplay("482917")).toBe("482 · 917");

    // Flipping a byte inside the injected tEXt chunk breaks CRC32 and fails closed.
    const tampered = new Uint8Array(embedded);
    tampered[tampered.length - 18] ^= 0xff;
    expect(await extractPairingFromPngBytes(tampered)).toBeNull();

    // Replacing an existing keyword chunk does not duplicate chunks.
    const replaced = injectPngTextChunk(embedded, PNG_PAIRING_CHUNK_KEYWORD, "p1.e30");
    expect(extractPngTextChunk(replaced, PNG_PAIRING_CHUNK_KEYWORD)).toBe("p1.e30");
  });

  it("supports one-step 6-digit relay pairing, gentle backoff/expiry stop, and PNG card drop/paste recognition in PairingModal", async () => {
    const onStartPairing = vi.fn().mockResolvedValue({
      mode: "relay_one_step",
      pairing_id: "pair-step-1",
      short_code: "482917",
      formatted_short_code: "482 · 917",
      code: "a2a-pair-v1.dummy-offer",
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 300_000).toISOString(),
      ttl_seconds: 300,
      org_id: "org-studio-pc",
      local_fingerprint: "sha256:abcdef1234567890",
    });
    const onPollPairing = vi.fn().mockResolvedValue({
      status: "awaiting_confirm",
      pairing_id: "pair-step-1",
      sas: "K7M2 · P9R4 · W3X8 · C6N5",
      peer: {
        kind: "ack",
        pairing_id: "pair-step-1",
        peer_org_id: "org-macbook",
        peer_principal_id: "alice",
        peer_harness_id: "h-mac",
        peer_org_public_key: "aa".repeat(32),
        peer_key_fingerprint: "sha256:peerfp",
        cards_count: 1,
        issued_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 300_000).toISOString(),
        endpoints: {},
        sas: "K7M2 · P9R4 · W3X8 · C6N5",
      },
    });
    const onConfirmPairing = vi.fn().mockResolvedValue({
      ok: true,
      pairing_id: "pair-step-1",
      peer_org_id: "org-macbook",
      imported_cards: 1,
    });
    const onLookupPairing = vi.fn().mockResolvedValue({
      ok: true,
      pairing_id: "pair-step-2",
      sas: "Q2W3 · E4R5 · T6Y7 · U8I9",
      peer: {
        kind: "offer",
        pairing_id: "pair-step-2",
        peer_org_id: "org-cloud",
        peer_principal_id: "bob",
        peer_harness_id: "h-cloud",
        peer_org_public_key: "bb".repeat(32),
        peer_key_fingerprint: "sha256:cloudfp",
        cards_count: 1,
        issued_at: new Date().toISOString(),
        expires_at: new Date(Date.now() + 300_000).toISOString(),
        endpoints: {},
        sas: "Q2W3 · E4R5 · T6Y7 · U8I9",
      },
    });
    const onRespondPairing = vi.fn().mockResolvedValue({
      ok: true,
      pairing_id: "pair-step-2",
      peer_org_id: "org-cloud",
      sas: "Q2W3 · E4R5 · T6Y7 · U8I9",
      ack_uploaded: true,
    });
    const onAcceptPairing = vi.fn().mockResolvedValue({
      peer_org_id: "org-offline",
      kind: "offer",
      ack_code: "a2a-pair-ack-v1.offline",
    });

    vi.useFakeTimers();
    render(PairingModal, {
      props: {
        open: true,
        m: getMessages("zh-CN"),
        localOrgId: "org-studio-pc",
        localFingerprint: "sha256:abcdef1234567890",
        relayUrl: "wss://relay.example.com",
        onClose: () => {},
        onStartPairing,
        onPollPairing,
        onConfirmPairing,
        onLookupPairing,
        onRespondPairing,
        onAcceptPairing,
      },
    });

    // Initiator generates 6-digit short code + particle globe.
    await fireEvent.click(screen.getByRole("button", { name: "生成 6 位配对码" }));
    await waitFor(() => {
      expect(screen.getByText("482 · 917")).toBeInTheDocument();
    });

    // Does not fire before the 3.5s cadence.
    await vi.advanceTimersByTimeAsync(2100);
    expect(onPollPairing).not.toHaveBeenCalled();

    // Polling receives responder identity + SAS at 3.5s -> one-click Confirm completes mutual trust.
    await vi.advanceTimersByTimeAsync(1500);
    await waitFor(() => {
      expect(screen.getByText("org-macbook")).toBeInTheDocument();
      expect(screen.getByText("K7M2 · P9R4 · W3X8 · C6N5")).toBeInTheDocument();
    });
    await fireEvent.click(screen.getByRole("button", { name: "确认信任" }));
    await waitFor(() => {
      expect(onConfirmPairing).toHaveBeenCalledWith("pair-step-1");
      expect(screen.getByText(/双向加密建信已完成: org-macbook/)).toBeInTheDocument();
    });

    // Switch to Accept tab and drop a PNG trust card carrying a 6-digit short code.
    vi.useRealTimers();
    await fireEvent.click(screen.getByRole("tab", { name: "接受配对" }));
    const pngBytes = await embedPairingIntoPngBytes(MINIMAL_1X1_PNG, {
      v: 1,
      short_code: "915204",
      code: "a2a-pair-v1.fallback",
    });
    const pngFile = new File([new Uint8Array(pngBytes)], "card.png", { type: "image/png" });
    Object.defineProperty(pngFile, "arrayBuffer", {
      value: async () => pngBytes.buffer.slice(pngBytes.byteOffset, pngBytes.byteOffset + pngBytes.byteLength),
    });
    const dropzone = screen.getByRole("region", {
      name: /拖入粒子地球 PNG 配对图/,
    });
    await fireEvent.drop(dropzone, { dataTransfer: { files: [pngFile] } });

    await waitFor(() => {
      expect(onLookupPairing).toHaveBeenCalledWith("915204", false);
      expect(screen.getByText("org-cloud")).toBeInTheDocument();
      expect(screen.getByText("Q2W3 · E4R5 · T6Y7 · U8I9")).toBeInTheDocument();
    });

    await fireEvent.click(screen.getByRole("button", { name: "确认信任" }));
    await waitFor(() => {
      expect(onRespondPairing).toHaveBeenCalledWith("pair-step-2");
      expect(screen.getByText(/已信任发起方/)).toBeInTheDocument();
    });
  });

  it("stops polling immediately on expired status and backs off on poll errors", async () => {
    const onStartPairing = vi.fn().mockResolvedValue({
      mode: "relay_one_step",
      pairing_id: "pair-backoff-1",
      short_code: "123456",
      formatted_short_code: "123 · 456",
      code: "a2a-pair-v1.backoff",
      issued_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 300_000).toISOString(),
      ttl_seconds: 300,
      org_id: "org-studio-pc",
      local_fingerprint: "sha256:abcdef1234567890",
    });
    const onPollPairing = vi
      .fn()
      .mockRejectedValueOnce(new Error("PAIRING_RATE_LIMITED: slow down"))
      .mockResolvedValueOnce({
        status: "expired",
        pairing_id: "pair-backoff-1",
      });

    vi.useFakeTimers();
    try {
      render(PairingModal, {
        props: {
          open: true,
          m: getMessages("zh-CN"),
          localOrgId: "org-studio-pc",
          localFingerprint: "sha256:abcdef1234567890",
          relayUrl: "wss://relay.example.com",
          onClose: () => {},
          onStartPairing,
          onPollPairing,
          onAcceptPairing: async () => ({ peer_org_id: "org-x", kind: "offer" }),
        },
      });

      await fireEvent.click(screen.getByRole("button", { name: "生成 6 位配对码" }));
      await waitFor(() => {
        expect(screen.getByText("123 · 456")).toBeInTheDocument();
      });

      // First poll at 3.5s hits PAIRING_RATE_LIMITED -> surfaces error and backs off to 7s.
      await vi.advanceTimersByTimeAsync(3600);
      await waitFor(() => {
        expect(onPollPairing).toHaveBeenCalledTimes(1);
        expect(screen.getByText(/PAIRING_RATE_LIMITED/)).toBeInTheDocument();
      });

      // Does not fire again at +3.5s because of 7s backoff.
      await vi.advanceTimersByTimeAsync(3600);
      expect(onPollPairing).toHaveBeenCalledTimes(1);

      // Fires at +7s total, receives expired, and stops polling permanently.
      await vi.advanceTimersByTimeAsync(3600);
      await waitFor(() => {
        expect(onPollPairing).toHaveBeenCalledTimes(2);
      });

      await vi.advanceTimersByTimeAsync(30000);
      expect(onPollPairing).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("uses minimalist `more` icon in TopNav, shortens probe button to 探测节点/Detect node, hardens sec-head-row wrap, and keeps 0 dead i18n keys", () => {
    expect(topNavRaw).toContain('<Icon name="more"');
    expect(topNavRaw).not.toContain('<Icon name="settings"');
    expect(getMessages("zh-CN").settingsProbeBtn).toBe("探测节点");
    expect(getMessages("en").settingsProbeBtn).toBe("Detect node");
    expect(settingsSheetRaw).toContain("flex-wrap: wrap");
    expect(onboardingSvelteRaw).toContain("flex-wrap: wrap");

    // Verify 0 dead keys across all desktop components/libs.
    const allUiSource = [
      appSvelteRaw,
      accessSvelteRaw,
      auditDetailRaw,
      auditSvelteRaw,
      cardsTsRaw,
      commandPaletteRaw,
      computeDetailRaw,
      detailSheetRaw,
      onboardingSvelteRaw,
      overviewCardRaw,
      overviewSvelteRaw,
      pairingModalRaw,
      peerDetailRaw,
      relayModeSelectorRaw,
      settingsSheetRaw,
      tooltipSvelteRaw,
      topNavRaw,
    ].join("\n");
    const keys = Object.keys(getMessages("zh-CN"));
    const unused = keys.filter(
      (k) =>
        !allUiSource.includes(`m.${k}`) &&
        !allUiSource.includes(`.${k}`) &&
        !allUiSource.includes(`"${k}"`),
    );
    expect(unused).toEqual([]);
  });

  it("renders built-in CLI execution mode toggle in AccessWorkspace with self_device-only tooltip and persists via control_select_agents (PUT /api/v1/agents)", async () => {
    const onSaveAgents = vi.fn().mockResolvedValue(undefined);
    const sampleAgents = {
      allowed_workdir: "/tmp/work",
      default_agent: "agy",
      agent_execution_modes: { agy: "safe" as const, codex: "auto_tools" as const },
      agents: [
        {
          id: "agy",
          display_name: "Antigravity CLI",
          kind: "builtin" as const,
          installed: true,
          selected: true,
          default: true,
          execution_mode: "safe" as const,
        },
        {
          id: "codex",
          display_name: "OpenAI Codex CLI",
          kind: "builtin" as const,
          installed: true,
          selected: false,
          execution_mode: "auto_tools" as const,
        },
        {
          id: "gemini",
          display_name: "Gemini CLI",
          kind: "builtin" as const,
          installed: false,
          selected: false,
          execution_mode: "safe" as const,
        },
        {
          id: "ollama-local",
          display_name: "Custom Ollama",
          kind: "custom" as const,
          installed: true,
          selected: true,
          execution_mode: "safe" as const,
        },
      ],
    };

    const { unmount } = render(AccessWorkspace, {
      props: {
        peers: [],
        pairings: [],
        agents: sampleAgents,
        surfaces: { surface_roots: [], worker_available: true },
        compute: { configured: false, active_on_node: false, jobs: [] },
        pairModalOpen: false,
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onOpenPairModal: () => {},
        onClosePairModal: () => {},
        onRevokePeer: async () => {},
        onCreatePairing: async () => ({ pairing_id: "p1", code: "c", expires_at: "" }),
        onAcceptPairing: async () => ({ peer_org_id: "o", kind: "offer" }),
        onRevokePairing: async () => {},
        onSaveAgents,
        onSaveSurfaces: async () => {},
      },
    });

    // Built-in installed/enabled agents show the dual-state toggle; missing built-ins and custom agents do not.
    const agyToggle = screen.getByTestId("agent-mode-toggle-agy");
    const codexToggle = screen.getByTestId("agent-mode-toggle-codex");
    expect(screen.queryByTestId("agent-mode-toggle-gemini")).toBeNull();
    expect(screen.queryByTestId("agent-mode-toggle-ollama-local")).toBeNull();

    const agySafeBtn = within(agyToggle).getByRole("button", { name: "纯对话" });
    const agyAutoBtn = within(agyToggle).getByRole("button", { name: "允许执行" });
    expect(agySafeBtn).toHaveAttribute("aria-pressed", "true");
    expect(agyAutoBtn).toHaveAttribute("aria-pressed", "false");

    const codexAutoBtn = within(codexToggle).getByRole("button", { name: "允许执行" });
    expect(codexAutoBtn).toHaveAttribute("aria-pressed", "true");

    // Switching agy from safe -> auto_tools calls onSaveAgents with agent_execution_modes map.
    await fireEvent.click(agyAutoBtn);
    await waitFor(() => {
      expect(onSaveAgents).toHaveBeenCalledWith(["agy", "ollama-local"], "agy", "/tmp/work", {
        agy: "auto_tools",
        codex: "auto_tools",
        gemini: "safe",
      });
    });

    // Verify bilingual Tooltip copy explicitly states self_device-only and friend/guest safe fallback.
    expect(getMessages("zh-CN").tooltipAgentExecMode).toContain("self_device");
    expect(getMessages("zh-CN").tooltipAgentExecMode).toContain("朋友与访客圈始终限制为安全模式");
    expect(getMessages("en").capAgentModeSafe).toBe("Chat only");
    expect(getMessages("en").capAgentModeAutoTools).toBe("Allow tools");
    expect(getMessages("en").tooltipAgentExecMode).toContain("self_device");
    expect(getMessages("en").tooltipAgentExecMode).toContain("Friends and Guests");
    expect(Object.keys(getMessages("zh-CN")).sort()).toEqual(
      Object.keys(getMessages("en")).sort(),
    );

    unmount();

    // End-to-end through App.svelte -> invoke("control_select_agents") with agent_execution_modes.
    (window as unknown as { __TAURI_INTERNALS__?: object }).__TAURI_INTERNALS__ = {};
    mockTauri.status = makeLiveStatus("wss://relay.example.com");
    mockTauri.agents = sampleAgents;
    mockTauri.calls = [];
    render(App);
    const navAccess = await screen.findByRole("button", { name: "权限" });
    await fireEvent.click(navAccess);
    const appAgyToggle = await screen.findByTestId("agent-mode-toggle-agy");
    await fireEvent.click(within(appAgyToggle).getByRole("button", { name: "允许执行" }));
    await waitFor(() => {
      const saveCall = mockTauri.calls.find((c) => c.cmd === "control_select_agents");
      expect(saveCall).toBeDefined();
      const payload = (saveCall?.args as { payload?: Record<string, unknown> })?.payload;
      expect(payload?.agent_execution_modes).toMatchObject({ agy: "auto_tools" });
    });
    delete (window as unknown as { __TAURI_INTERNALS__?: object }).__TAURI_INTERNALS__;
  });
});
