import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import appSvelteRaw from "../App.svelte?raw";
import auditSvelteRaw from "../components/AuditWorkspace.svelte?raw";
import type {
  AgentsResponse,
  AuditResponse,
  BootstrapStatus,
  ComputeResponse,
  NodeStatusResponse,
  PairingRecord,
  PendingApproval,
  StartupMode,
  SurfacesResponse,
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
      case "control_surfaces":
        return mockTauri.surfaces;
      case "control_compute":
        return mockTauri.compute;
      case "control_audit":
        return mockTauri.audit;
      case "control_decide_approval": {
        const a = args as { approvalId: string };
        mockTauri.approvals = mockTauri.approvals.filter((x) => x.approval_id !== a.approvalId);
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
            managed_relay_running: nextMode === "local_quickstart" && nextRelay.startsWith("ws://127.0.0.1"),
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
import ApprovalsWorkspace from "../components/ApprovalsWorkspace.svelte";
import AuditWorkspace from "../components/AuditWorkspace.svelte";
import DevicesWorkspace from "../components/DevicesWorkspace.svelte";
import OnboardingView from "../components/OnboardingView.svelte";
import SettingsWorkspace from "../components/SettingsWorkspace.svelte";
import Topbar from "../components/Topbar.svelte";
import { getMessages } from "../lib/i18n";
import { encodeQrSvgData } from "../lib/qr";
import { resetTooltipGroupForTest, TOOLTIP_OPEN_DELAY_MS, TOOLTIP_WARM_GRACE_MS } from "../lib/tooltip";
import {
  formatCountdown,
  formatFutureExpiry,
  formatRelayHost,
  humanizeAuditRow,
  inferRelayMode,
} from "../lib/humanize";

function makeLiveStatus(relayUrl = "ws://127.0.0.1:9000"): NodeStatusResponse {
  return {
    node: {
      org_id: "org-studio-pc",
      principal_id: "operator",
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

function makeApproval(id = "appr_1"): PendingApproval {
  return {
    approval_id: id,
    operation: "compute.run",
    job_id: "local-whisper-transcribe",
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
    suggested_principal: "operator",
    configured_org_id: "org-studio-pc",
    configured_principal_id: "operator",
    configured_relay_url: "ws://127.0.0.1:9000",
    allow_insecure_loopback: true,
    with_local_oracle: true,
    sidecars_ready: true,
    mcp_sidecar_path: "/opt/A2A-Link/a2a-mcp",
    mcp_config_json: '{"mcpServers":{"a2a-link":{"command":"/opt/A2A-Link/a2a-mcp"}}}',
    ...overrides,
  };
}

beforeEach(() => {
  delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__;
  document.documentElement.dataset.theme = "light";
  document.documentElement.lang = "zh-CN";
  mockTauri.enabled = false;
  mockTauri.bootstrap = null;
  mockTauri.status = null;
  mockTauri.approvals = [];
  mockTauri.peers = [];
  mockTauri.pairings = [];
  mockTauri.audit = { verified: true, total_events: 0, events: [] };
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

describe("Bilingual audit, countdown & relay helpers", () => {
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

    // policy.decision_recorded with failed receipt highlights block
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

    // All key protocol error codes map cleanly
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

    // Unknown event fallback never leaks raw dot.case/snake_case
    const unknownZh = humanizeAuditRow(
      {
        sequence: 4,
        event: { event_name: "custom.future_internal_event", occurred_at: new Date().toISOString() },
      },
      "zh-CN",
    );
    expect(unknownZh.title).not.toContain("custom.future_internal_event");
    expect(unknownZh.title).not.toContain("节点记录 ·");
  });

  it("formats countdowns cleanly and infers local vs cross-device relay modes", () => {
    expect(formatCountdown(90_000)).toBe("1:30");
    expect(formatCountdown(5_000)).toBe("0:05");
    const fiveMinLater = new Date(Date.now() + 5 * 60_000).toISOString();
    expect(formatFutureExpiry(fiveMinLater, "zh-CN")).toContain("分钟后过期");
    expect(formatFutureExpiry(fiveMinLater, "en")).toContain("m left");

    expect(inferRelayMode("ws://127.0.0.1:9000", true)).toBe("local_quickstart");
    expect(inferRelayMode("ws://127.0.0.1:41222", true)).toBe("local_quickstart");
    expect(inferRelayMode("ws://127.0.0.1:41222", false, "local_quickstart")).toBe("local_quickstart");
    expect(inferRelayMode("ws://127.0.0.1:9443", false, "cross_device")).toBe("cross_device");
    expect(inferRelayMode("ws://127.0.0.1:9000", false, "cross_device")).toBe("cross_device");
    expect(inferRelayMode("wss://relay.example.com", false, "local_quickstart")).toBe("cross_device");
    expect(inferRelayMode("wss://relay.example.com", false)).toBe("cross_device");
    expect(formatRelayHost("wss://relay.example.com:8443")).toBe("relay.example.com:8443");

    const zhKeys = Object.keys(getMessages("zh-CN")).sort();
    const enKeys = Object.keys(getMessages("en")).sort();
    expect(zhKeys).toEqual(enKeys);
  });
});

describe("A2A-Link Desktop v0.5.5 Lifecycle, Motion, Tooltip & P2 Fixes", () => {
  it("shows clean connection state in non-Tauri browser preview with zero fake approvals", async () => {
    render(App);

    expect(
      await screen.findByRole("heading", { name: "请在桌面端启动或手动连接控制面" }),
    ).toBeInTheDocument();
    expect(screen.queryByText("演示")).not.toBeInTheDocument();
    expect(screen.queryByText("模拟请求")).not.toBeInTheDocument();
    expect(screen.queryByText("语音转写 · 会议录音")).not.toBeInTheDocument();
  });

  it("renders real workbench without demo controls, removes recent-audit clutter on approvals, folds audit tech details, and clarifies unavailable agents", async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockTauri.status = makeLiveStatus("ws://127.0.0.1:9000");
    mockTauri.bootstrap = makeBootstrap();
    mockTauri.approvals = [makeApproval("appr_live_1")];
    mockTauri.peers = [
      {
        org_id: "org:macbook-studio",
        principal_id: "alice",
        harness_id: "a2a-node",
        online: true,
      },
    ];
    mockTauri.agents = {
      agents: [
        {
          id: "opencode",
          display_name: "OpenCode CLI",
          installed: false,
          selected: false,
          readiness: "unavailable",
        },
      ],
      allowed_workdir: "/tmp/work",
    };
    mockTauri.surfaces = {
      surface_roots: ["/tmp/docs", "/tmp/Desktop"],
      worker_available: true,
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
            actor: { org_id: "org:macbook-studio" },
            trace_id: "trace-secret-999",
          },
        },
      ],
    };

    render(App);

    // Real approvals workspace rendered; zero demo buttons anywhere
    expect(await screen.findByRole("heading", { name: "审批队列" })).toBeInTheDocument();
    expect(screen.getAllByText(/local-whisper-transcribe/).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText("最近记录")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "演示" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "模拟请求" })).not.toBeInTheDocument();

    // Brand logo remains visible when sidebar collapses and expands
    expect(screen.getByAltText("A2A-Link")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Collapse sidebar" }));
    expect(screen.getByAltText("A2A-Link")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "Expand sidebar" }));

    // Approve live request -> shows clean single-layer empty state with telemetry links
    await fireEvent.click(screen.getByRole("button", { name: /^允许本次执行/ }));
    await waitFor(() => {
      expect(screen.getByText("当前没有待确认请求")).toBeInTheDocument();
    });
    expect(screen.getByRole("navigation", { name: "节点保护已开启" })).toBeInTheDocument();
    expect(screen.getByText("已信任设备")).toBeInTheDocument();
    expect(screen.getByText("已开启能力")).toBeInTheDocument();
    expect(screen.getByText("已校验审计")).toBeInTheDocument();
    expect(screen.queryByLabelText("Inspector")).not.toBeInTheDocument();

    // Navigate to Audit via empty state telemetry link -> plain-language summary shown, tech details collapsed by default
    await fireEvent.click(screen.getByRole("button", { name: /已校验审计/ }));
    expect(await screen.findByRole("heading", { name: "安全审计" })).toBeInTheDocument();
    expect(screen.getAllByText("完成访问安全检查").length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/trace-secret-999/)).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "查看技术详情（开发者）" }));
    expect(screen.getByText(/trace-secret-999/)).toBeInTheDocument();

    // Navigate to Capabilities -> unavailable agent shows clear hint & disabled switch; multi-folder hint shown
    await fireEvent.click(screen.getByRole("button", { name: /本机能力/ }));
    expect(await screen.findByRole("heading", { name: "本机能力" })).toBeInTheDocument();
    expect(screen.getAllByText("暂不可用").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByRole("switch", { name: "OpenCode CLI" })).toBeDisabled();
    expect(screen.getByText(/已共享多个目录时/)).toBeInTheDocument();

    // Command palette omits simulate command
    await fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const paletteInput = await screen.findByPlaceholderText(/输入页面名称或操作指令/);
    expect(screen.queryByText(/模拟一条新的审批请求/)).not.toBeInTheDocument();
    await fireEvent.keyDown(paletteInput, { key: "Escape" });

    // Clicking sidebar relay status card jumps straight to Settings
    await fireEvent.click(screen.getByRole("button", { name: /本机中继/ }));
    expect(await screen.findByRole("heading", { name: "节点设置" })).toBeInTheDocument();

    // 2-choice relay mode cards show active badge on Local Quickstart
    expect(screen.getByText("当前使用中")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("radio", { name: /跨设备公网中继/ }));
    const relayInput = screen.getByPlaceholderText("wss://relay.example.com");
    await fireEvent.input(relayInput, { target: { value: "wss://relay.v052.example" } });
    const passInput = screen.getByPlaceholderText(/输入本机密钥口令/);
    await fireEvent.input(passInput, { target: { value: "node-pass-052" } });
    await fireEvent.click(screen.getByRole("button", { name: "应用并重启节点" }));

    await waitFor(() => {
      expect(mockTauri.calls).toContainEqual({
        cmd: "unlock_and_start_node",
        args: {
          passphrase: "node-pass-052",
          relayUrl: "wss://relay.v052.example",
          allowInsecureLoopback: false,
          relayMode: "cross_device",
        },
      });
    });

    // Stop managed node -> transitions straight to clean Unlock view, never demo data
    await fireEvent.click(screen.getByRole("button", { name: "停止托管节点" }));
    expect(await screen.findByRole("heading", { name: "解锁并启动本机节点" })).toBeInTheDocument();
    expect(screen.queryByText("语音转写 · 会议录音")).not.toBeInTheDocument();
  });

  it("supports zero-CLI 2-step onboarding without demo button and unlock-time relay switching", async () => {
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
    expect(screen.queryByRole("button", { name: /先体验离线演示/ })).not.toBeInTheDocument();
    expect(screen.getByAltText("A2A-Link")).toBeInTheDocument();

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

    // Fix relay URL and retry without re-entering passphrase
    await fireEvent.input(relayInput, { target: { value: "wss://relay.example.com" } });
    await fireEvent.click(screen.getByRole("button", { name: "初始化并启动节点" }));
    await waitFor(() => {
      expect(onSetupAndStart).toHaveBeenCalledTimes(2);
    });
    expect(onSetupAndStart.mock.calls[1][0]).toEqual({
      org: "org-studio-pc",
      principal: "operator",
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

    // Expand relay mode switcher before unlocking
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

  it("preserves local_quickstart vs cross_device loopback mode on unlock view after node stop", async () => {
    const onSetupAndStart = vi.fn().mockResolvedValue(undefined);
    const onUnlockAndStart = vi.fn().mockResolvedValue(undefined);

    const { unmount } = render(OnboardingView, {
      props: {
        bootstrap: makeBootstrap({
          stage: "needs_unlock",
          initialized: true,
          managed_running: false,
          managed_relay_running: false,
          configured_relay_url: "ws://127.0.0.1:41222",
          configured_relay_mode: "local_quickstart",
          allow_insecure_loopback: true,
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

    expect(screen.getByText("本机快速中继")).toBeInTheDocument();
    expect(screen.getByText("ws://127.0.0.1:41222")).toBeInTheDocument();
    unmount();

    render(OnboardingView, {
      props: {
        bootstrap: makeBootstrap({
          stage: "needs_unlock",
          initialized: true,
          managed_running: false,
          managed_relay_running: false,
          configured_relay_url: "ws://127.0.0.1:9443",
          configured_relay_mode: "cross_device",
          allow_insecure_loopback: true,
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

    expect(screen.getByText("跨设备公网中继")).toBeInTheDocument();
    expect(screen.getByText("ws://127.0.0.1:9443")).toBeInTheDocument();
  });

  it("blocks managed restart on external live node, folds raw MCP JSON and advanced connect by default in Settings", async () => {
    const onCopyText = vi.fn().mockResolvedValue(true);

    render(SettingsWorkspace, {
      props: {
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
    expect(
      screen.getByText(/请先停止当前外部运行的 a2a-node 进程/),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "应用并重启节点" })).not.toBeInTheDocument();

    // MCP JSON snippet and manual control-plane form are collapsed by default
    expect(screen.queryByText(/"mcpServers"/)).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText(/粘贴 control-api.json/)).not.toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "一键复制 MCP 配置" }));
    expect(onCopyText).toHaveBeenCalledWith(
      '{"mcpServers":{"a2a-link":{"command":"/opt/A2A-Link/a2a-mcp"}}}',
    );

    // Expanding MCP JSON and Advanced connection reveals both blocks
    await fireEvent.click(screen.getByRole("button", { name: "查看配置 JSON" }));
    expect(screen.getByText(/"mcpServers"/)).toBeInTheDocument();

    await fireEvent.click(screen.getByRole("button", { name: "高级连接设置（开发者）" }));
    expect(screen.getByPlaceholderText(/粘贴 control-api.json/)).toBeInTheDocument();
  });

  it("supports Tooltip warmup delay (320ms), 0ms instant switching in grace period, keyboard focus, and Escape close", async () => {
    vi.useFakeTimers();

    render(Topbar, {
      props: {
        section: "approvals",
        nodeLabel: "org-studio-pc / operator",
        connected: true,
        sseState: "connected",
        killActive: false,
        busyKill: false,
        m: getMessages("zh-CN"),
        onOpenCommand: () => {},
        onRefresh: () => {},
        onToggleKill: () => {},
      },
    });

    const searchBtn = screen.getByRole("button", { name: /搜索或指令/ });
    const refreshBtn = screen.getByRole("button", { name: "刷新数据" });
    const killBtn = screen.getByRole("button", { name: "暂停节点" });

    // First hover waits 320ms before showing
    await fireEvent.mouseEnter(searchBtn.parentElement!);
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(TOOLTIP_OPEN_DELAY_MS - 20);
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(25);
    const firstTooltip = screen.getByRole("tooltip");
    expect(firstTooltip).toHaveTextContent(/打开命令面板/);
    expect(firstTooltip.parentElement).toBe(document.body);
    expect(searchBtn.getAttribute("aria-describedby")).toBe(firstTooltip.id);

    // Moving to adjacent button while open switches immediately (0ms delay) and updates aria-describedby
    await fireEvent.mouseLeave(searchBtn.parentElement!);
    expect(searchBtn.hasAttribute("aria-describedby")).toBe(false);
    await fireEvent.mouseEnter(refreshBtn.parentElement!);
    const secondTooltip = screen.getByRole("tooltip");
    expect(secondTooltip).toHaveTextContent("刷新数据");
    expect(secondTooltip.parentElement).toBe(document.body);
    expect(refreshBtn.getAttribute("aria-describedby")).toBe(secondTooltip.id);

    // Leaving and re-entering within 250ms grace period also opens with 0ms delay
    await fireEvent.mouseLeave(refreshBtn.parentElement!);
    await vi.advanceTimersByTimeAsync(TOOLTIP_WARM_GRACE_MS - 50);
    await fireEvent.mouseEnter(killBtn.parentElement!);
    expect(screen.getByRole("tooltip")).toHaveTextContent(/立即阻断所有远端调用/);

    // Escape closes tooltip immediately
    await fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("tooltip")).not.toBeInTheDocument();

    // After Escape cooled the group, keyboard focus displays tooltip cleanly
    await fireEvent.keyDown(window, { key: "Tab" });
    await fireEvent.focusIn(searchBtn);
    expect(screen.getByRole("tooltip")).toHaveTextContent(/打开命令面板/);
  });

  it("renders pure-typography telemetry links on empty approvals and routes clicks to Devices, Capabilities, and Audit", async () => {
    const onOpenDevices = vi.fn();
    const onOpenCapabilities = vi.fn();
    const onOpenAudit = vi.fn();

    render(ApprovalsWorkspace, {
      props: {
        status: makeLiveStatus(),
        approvals: [],
        approvalSyncedAtMs: Date.now(),
        locale: "zh-CN",
        busyKill: false,
        shortcutsDisabled: false,
        peerCount: 2,
        capabilityCount: 4,
        auditCount: 19,
        auditVerified: true,
        m: getMessages("zh-CN"),
        onDecide: async () => {},
        onDismissExpired: () => {},
        onResumeNode: async () => {},
        onOpenDevices,
        onOpenCapabilities,
        onOpenAudit,
      },
    });

    await fireEvent.click(screen.getByRole("button", { name: /2\s*已信任设备/ }));
    expect(onOpenDevices).toHaveBeenCalledTimes(1);

    await fireEvent.click(screen.getByRole("button", { name: /4\s*已开启能力/ }));
    expect(onOpenCapabilities).toHaveBeenCalledTimes(1);

    await fireEvent.click(screen.getByRole("button", { name: /19\s*已校验审计/ }));
    expect(onOpenAudit).toHaveBeenCalledTimes(1);
  });

  it("pauses toast countdown on hover and resumes for the remaining duration on mouse leave", async () => {
    vi.useFakeTimers();
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    mockTauri.status = makeLiveStatus("ws://127.0.0.1:9000");
    mockTauri.bootstrap = makeBootstrap();

    render(App);

    const toastEl = await screen.findByRole("status");
    expect(toastEl).toHaveTextContent("已连接本机安全节点");

    // Advance 2000ms of 3400ms, then hover
    await vi.advanceTimersByTimeAsync(2000);
    await fireEvent.mouseEnter(toastEl);
    expect(toastEl).toHaveClass("paused");

    // Advancing past original 3400ms must keep toast alive while hovered
    await vi.advanceTimersByTimeAsync(3000);
    expect(screen.getByRole("status")).toHaveTextContent("已连接本机安全节点");

    // Mouse leave resumes only the remaining ~1400ms
    await fireEvent.mouseLeave(toastEl);
    expect(toastEl).not.toHaveClass("paused");
    await vi.advanceTimersByTimeAsync(1000);
    expect(screen.getByRole("status")).toBeInTheDocument();

    await vi.advanceTimersByTimeAsync(500);
    expect(screen.queryByRole("status")).not.toBeInTheDocument();
  });

  it("fixes P2: AuditWorkspace developer <pre> inserts newline after error_code and DevicesWorkspace localizes capability separator", async () => {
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

    await fireEvent.click(screen.getByRole("button", { name: "查看技术详情（开发者）" }));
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

    const { unmount: unmountZh } = render(DevicesWorkspace, {
      props: {
        peers: [peer],
        pairings: [],
        pairModalOpen: false,
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onOpenPairModal: () => {},
        onClosePairModal: () => {},
        onRevokePeer: async () => {},
        onCreatePairing: async () => ({ pairing_id: "p", code: "c", expires_at: new Date().toISOString() }),
        onAcceptPairing: async () => ({ peer_org_id: "org:x", kind: "k" }),
        onRevokePairing: async () => {},
      },
    });
    expect(screen.getByText("只读目录、AI 助手 (1)")).toBeInTheDocument();
    unmountZh();

    render(DevicesWorkspace, {
      props: {
        peers: [peer],
        pairings: [],
        pairModalOpen: false,
        locale: "en",
        m: getMessages("en"),
        onOpenPairModal: () => {},
        onClosePairModal: () => {},
        onRevokePeer: async () => {},
        onCreatePairing: async () => ({ pairing_id: "p", code: "c", expires_at: new Date().toISOString() }),
        onAcceptPairing: async () => ({ peer_org_id: "org:x", kind: "k" }),
        onRevokePairing: async () => {},
      },
    });
    expect(screen.getByText("Read-only folders, Agents (1)")).toBeInTheDocument();
  });

  it("portals pairing modal backdrop to document.body and avoids forwards transform/background locks on stage-view and SSE audit rows", async () => {
    const { container, unmount } = render(DevicesWorkspace, {
      props: {
        peers: [],
        pairings: [],
        pairModalOpen: true,
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onOpenPairModal: () => {},
        onClosePairModal: () => {},
        onRevokePeer: async () => {},
        onCreatePairing: async () => ({ pairing_id: "p", code: "c", expires_at: new Date().toISOString() }),
        onAcceptPairing: async () => ({ peer_org_id: "org:x", kind: "k" }),
        onRevokePairing: async () => {},
      },
    });

    const dialog = screen.getByRole("dialog", { name: "配对新设备" });
    const backdrop = dialog.parentElement!;
    expect(backdrop).toHaveClass("modal-backdrop");
    expect(backdrop.parentElement).toBe(document.body);
    expect(container.querySelector(".modal-backdrop")).toBeNull();

    unmount();
    expect(document.body.querySelector(".modal-backdrop")).toBeNull();

    // Verify AuditWorkspace chain-state badge is keyboard-focusable for tooltip access
    const { unmount: unmountAudit } = render(AuditWorkspace, {
      props: {
        audit: { verified: true, total_events: 0, events: [] },
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onReload: async () => {},
      },
    });
    const chainBadge = screen.getByText("签名链完整").closest(".chain-state");
    expect(chainBadge).toHaveAttribute("tabindex", "0");
    unmountAudit();

    // Verify CSS animation fill modes do not leave permanent transform/background locks
    const stageViewRule = appSvelteRaw.match(/\.stage-view\s*\{[^}]*\}/)?.[0] ?? "";
    expect(stageViewRule).toContain("backwards");
    expect(stageViewRule).not.toMatch(/\b(both|forwards)\b/);

    const sseRowRule = auditSvelteRaw.match(/\.table-row\.row-sse-new\s*\{[^}]*\}/)?.[0] ?? "";
    expect(sseRowRule).toContain("sse-row-enter 220ms var(--ease-out-quint) backwards");
    expect(sseRowRule).toContain("sse-hairline-fade 900ms var(--ease-out-quart);");
  });
});
