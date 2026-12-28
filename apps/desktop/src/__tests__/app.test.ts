import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import App from "../App.svelte";
import OnboardingView from "../components/OnboardingView.svelte";
import SettingsWorkspace from "../components/SettingsWorkspace.svelte";
import { getMessages } from "../lib/i18n";
import { createInitialDemoStore } from "../lib/demoData";
import { encodeQrSvgData } from "../lib/qr";
import { formatCountdown, formatFutureExpiry, humanizeAuditRow } from "../lib/humanize";

describe("QR encoder", () => {
  it("encodes pairing strings into valid SVG path geometry", () => {
    const res = encodeQrSvgData("a2a-pair-v1.sample.test-code-123");
    expect(res).not.toBeNull();
    expect(res!.size).toBeGreaterThan(21);
    expect(res!.path.startsWith("M")).toBe(true);
  });
});

describe("Bilingual audit & time formatting", () => {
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

  it("formats countdowns cleanly as M:SS and future expiry timestamps", () => {
    expect(formatCountdown(90_000)).toBe("1:30");
    expect(formatCountdown(5_000)).toBe("0:05");
    const fiveMinLater = new Date(Date.now() + 5 * 60_000).toISOString();
    expect(formatFutureExpiry(fiveMinLater, "zh-CN")).toContain("分钟后过期");
    expect(formatFutureExpiry(fiveMinLater, "en")).toContain("m left");
  });
});

describe("A2A-Link Desktop Svelte 5 Master-Detail Workspace", () => {
  it("renders approval queue with inspector, allows single-use decision, and navigates all workspaces", async () => {
    render(App);

    // Default view: Approvals queue + right inspector with clean Chinese copy
    expect(await screen.findByRole("heading", { name: "审批队列" })).toBeInTheDocument();
    expect(screen.getAllByText("语音转写 · 会议录音").length).toBeGreaterThanOrEqual(1);

    // Ensure no unprofessional placeholder names appear on screen
    expect(screen.queryByText(/\bdick\b/i)).not.toBeInTheDocument();

    // Technical payload collapsed by default, expands on toggle
    expect(screen.queryByText(/request_hash:/)).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: /原始参数与摘要/ }));
    expect(screen.getByText(/request_hash:/)).toBeInTheDocument();

    // Approve both sample requests
    await fireEvent.click(screen.getByRole("button", { name: /^允许本次执行/ }));
    await fireEvent.click(screen.getByRole("button", { name: /^允许本次执行/ }));
    await waitFor(() => {
      expect(screen.getByText("当前没有待审批请求")).toBeInTheDocument();
    });

    // Navigate to Audit log
    await fireEvent.click(screen.getByRole("button", { name: /安全审计/ }));
    expect(await screen.findByText("签名链完整")).toBeInTheDocument();

    // Navigate to Trusted devices and generate pairing QR
    await fireEvent.click(screen.getByRole("button", { name: /已信设备/ }));
    expect(await screen.findByRole("heading", { name: "已信设备" })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: /配对新设备/ }));
    await fireEvent.click(screen.getByRole("button", { name: /生成一次性配对码/ }));
    expect(await screen.findByRole("img", { name: "配对新设备" })).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "关闭" }));

    // Navigate to Capabilities
    await fireEvent.click(screen.getByRole("button", { name: /本机能力/ }));
    expect(await screen.findByRole("heading", { name: "本机 AI 助手" })).toBeInTheDocument();
    expect(screen.getByText("只读共享目录")).toBeInTheDocument();
    expect(screen.getByText("受控算力模板")).toBeInTheDocument();

    // Navigate to Settings and verify theme + language switch
    await fireEvent.click(screen.getByRole("button", { name: /节点设置/ }));
    expect(await screen.findByText("运行模式与节点连接")).toBeInTheDocument();
    expect(document.documentElement.dataset.theme).toBe("light");
    await fireEvent.click(screen.getAllByRole("button", { name: "深色" })[0]);
    expect(document.documentElement.dataset.theme).toBe("dark");

    await fireEvent.click(screen.getByRole("button", { name: "English" }));
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeInTheDocument();
  });

  it("supports emergency pause and prevents Y shortcut while command palette is open", async () => {
    render(App);
    expect(await screen.findByRole("heading", { name: "审批队列" })).toBeInTheDocument();

    // Pause node
    await fireEvent.click(screen.getByRole("button", { name: "暂停节点" }));
    expect(await screen.findByText("节点已暂停，远端调用已全部阻断")).toBeInTheDocument();

    // Resume node
    await fireEvent.click(screen.getAllByRole("button", { name: "恢复连接" })[0]);
    await waitFor(() => {
      expect(screen.queryByText("节点已暂停，远端调用已全部阻断")).not.toBeInTheDocument();
    });

    // Open Command Palette via Ctrl+K and confirm Y does not approve behind modal
    await fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const paletteInput = await screen.findByPlaceholderText(/输入页面名称或操作指令/);
    expect(paletteInput).toBeInTheDocument();
    await fireEvent.keyDown(paletteInput, { key: "y" });
    expect(screen.getAllByText("语音转写 · 会议录音").length).toBeGreaterThanOrEqual(1);

    // Keyboard Escape from focused palette input closes the palette cleanly
    await fireEvent.keyDown(paletteInput, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByPlaceholderText(/输入页面名称或操作指令/)).not.toBeInTheDocument();
    });

    // Keyboard ArrowDown + Enter from focused palette input navigates and executes
    await fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const paletteInput2 = await screen.findByPlaceholderText(/输入页面名称或操作指令/);
    // Index 0 = Approvals, 1 = Simulate sample, 2 = Audit log
    await fireEvent.keyDown(paletteInput2, { key: "ArrowDown" });
    await fireEvent.keyDown(paletteInput2, { key: "ArrowDown" });
    await fireEvent.keyDown(paletteInput2, { key: "Enter" });
    expect(await screen.findByText("签名链完整")).toBeInTheDocument();

    // Open Pairing Modal, focus inside modal, and confirm Escape closes it
    await fireEvent.click(screen.getByRole("button", { name: /已信设备/ }));
    await fireEvent.click(screen.getByRole("button", { name: /配对新设备/ }));
    const pairBtn = await screen.findByRole("button", { name: /生成一次性配对码/ });
    pairBtn.focus();
    await fireEvent.keyDown(pairBtn, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "配对新设备" })).not.toBeInTheDocument();
    });
  });

  it("supports zero-CLI 2-step onboarding and unlock views without persisting passphrases", async () => {
    const onSetupAndStart = vi.fn().mockResolvedValue(undefined);
    const onUnlockAndStart = vi.fn().mockResolvedValue(undefined);
    const onTryDemo = vi.fn();

    const { unmount } = render(OnboardingView, {
      props: {
        bootstrap: {
          stage: "needs_setup",
          initialized: false,
          managed_running: false,
          managed_relay_running: false,
          state_dir: "/tmp/a2a-test",
          suggested_org: "org-studio-pc",
          suggested_principal: "operator",
          allow_insecure_loopback: false,
          with_local_oracle: true,
          sidecars_ready: true,
          mcp_sidecar_path: "/opt/a2a/a2a-mcp",
          mcp_config_json: '{"mcpServers":{}}',
        },
        theme: "light",
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onTryDemo,
        onToggleTheme: () => {},
        onToggleLocale: () => {},
        onSetupAndStart,
        onUnlockAndStart,
      },
    });

    expect(screen.getByText("欢迎使用 A2A-Link")).toBeInTheDocument();
    const passInput = screen.getByPlaceholderText("至少 8 位字符，用于加密本地私钥") as HTMLInputElement;
    const confirmInput = screen.getByPlaceholderText("再次输入密钥口令") as HTMLInputElement;
    await fireEvent.input(passInput, { target: { value: "strong-pass-123" } });
    await fireEvent.input(confirmInput, { target: { value: "strong-pass-123" } });
    await fireEvent.click(screen.getByRole("button", { name: /下一步/ }));

    expect(await screen.findByText("本机快速体验")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("radio", { name: /跨设备互联/ }));
    const relayInput = screen.getByPlaceholderText("wss://relay.example.com");
    await fireEvent.input(relayInput, { target: { value: "wss://relay.example.com" } });
    await fireEvent.click(screen.getByRole("button", { name: "初始化并启动节点" }));

    expect(onSetupAndStart).toHaveBeenCalledWith({
      org: "org-studio-pc",
      principal: "operator",
      mode: "cross_device",
      relayUrl: "wss://relay.example.com",
      allowInsecureLoopback: false,
      passphrase: "strong-pass-123",
    });

    unmount();

    render(OnboardingView, {
      props: {
        bootstrap: {
          stage: "needs_unlock",
          initialized: true,
          managed_running: false,
          managed_relay_running: false,
          state_dir: "/tmp/a2a-test",
          suggested_org: "org-studio-pc",
          suggested_principal: "operator",
          configured_org_id: "org-studio-pc",
          configured_principal_id: "operator",
          configured_relay_url: "ws://127.0.0.1:9000",
          allow_insecure_loopback: true,
          with_local_oracle: true,
          sidecars_ready: true,
          mcp_sidecar_path: "/opt/a2a/a2a-mcp",
          mcp_config_json: '{"mcpServers":{}}',
        },
        theme: "light",
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onTryDemo,
        onToggleTheme: () => {},
        onToggleLocale: () => {},
        onSetupAndStart,
        onUnlockAndStart,
      },
    });

    const unlockPass = screen.getByPlaceholderText(/输入本机密钥口令/) as HTMLInputElement;
    await fireEvent.input(unlockPass, { target: { value: "unlock-pass-456" } });
    await fireEvent.click(screen.getByRole("button", { name: "解锁并启动本机节点" }));
    expect(onUnlockAndStart).toHaveBeenCalledWith("unlock-pass-456");
    expect(unlockPass.value).toBe("");
  });

  it("renders managed node controls and copyable a2a-mcp host snippet in Settings", async () => {
    const demo = createInitialDemoStore();
    const onStopManagedNode = vi.fn().mockResolvedValue(undefined);
    const onCopyText = vi.fn().mockResolvedValue(true);

    render(SettingsWorkspace, {
      props: {
        status: demo.status,
        mode: "live",
        theme: "light",
        locale: "zh-CN",
        autostart: false,
        minimizeToTray: true,
        bootstrap: {
          stage: "live",
          initialized: true,
          managed_running: true,
          managed_relay_running: true,
          state_dir: "/home/demo/.a2a-link",
          suggested_org: "org-demo",
          suggested_principal: "demo",
          configured_relay_url: "ws://127.0.0.1:9000",
          allow_insecure_loopback: true,
          with_local_oracle: true,
          sidecars_ready: true,
          mcp_sidecar_path: "/opt/A2A-Link/a2a-mcp",
          mcp_config_json: '{"mcpServers":{"a2a-link":{"command":"/opt/A2A-Link/a2a-mcp"}}}',
        },
        m: getMessages("zh-CN"),
        onSwitchMode: async () => {},
        onConnectManual: async () => {},
        onStopManagedNode,
        onUnlockOrRestartNode: async () => {},
        onCopyText,
        onSetTheme: () => {},
        onSetLocale: () => {},
        onToggleMinimizeToTray: async () => {},
        onToggleAutostart: async () => {},
      },
    });

    expect(screen.getByText("托管节点与中继控制")).toBeInTheDocument();
    expect(screen.getByText("/opt/A2A-Link/a2a-mcp")).toBeInTheDocument();
    await fireEvent.click(screen.getByRole("button", { name: "停止托管节点" }));
    expect(onStopManagedNode).toHaveBeenCalledTimes(1);

    await fireEvent.click(screen.getByRole("button", { name: "一键复制 MCP 配置" }));
    expect(onCopyText).toHaveBeenCalledWith(
      '{"mcpServers":{"a2a-link":{"command":"/opt/A2A-Link/a2a-mcp"}}}',
    );
  });

  it("preserves passphrase across Step 2 retry after error and blocks managed restart on external live node", async () => {
    const onSetupAndStart = vi
      .fn()
      .mockRejectedValueOnce(new Error("中继地址格式无效"))
      .mockResolvedValueOnce(undefined);
    const onUnlockAndStart = vi.fn().mockResolvedValue(undefined);

    const { unmount } = render(OnboardingView, {
      props: {
        bootstrap: {
          stage: "needs_setup",
          initialized: false,
          managed_running: false,
          managed_relay_running: false,
          state_dir: "/tmp/a2a-test",
          suggested_org: "org-studio-pc",
          suggested_principal: "operator",
          allow_insecure_loopback: false,
          with_local_oracle: true,
          sidecars_ready: true,
          mcp_sidecar_path: "/opt/a2a/a2a-mcp",
          mcp_config_json: '{"mcpServers":{}}',
        },
        theme: "light",
        locale: "zh-CN",
        m: getMessages("zh-CN"),
        onTryDemo: () => {},
        onToggleTheme: () => {},
        onToggleLocale: () => {},
        onSetupAndStart,
        onUnlockAndStart,
      },
    });

    const passInput = screen.getByPlaceholderText("至少 8 位字符，用于加密本地私钥") as HTMLInputElement;
    const confirmInput = screen.getByPlaceholderText("再次输入密钥口令") as HTMLInputElement;
    await fireEvent.input(passInput, { target: { value: "retry-pass-987" } });
    await fireEvent.input(confirmInput, { target: { value: "retry-pass-987" } });
    await fireEvent.click(screen.getByRole("button", { name: /下一步/ }));

    await fireEvent.click(screen.getByRole("radio", { name: /跨设备互联/ }));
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
    expect(onSetupAndStart.mock.calls[1][0].passphrase).toBe("retry-pass-987");

    unmount();

    const demo = createInitialDemoStore();
    render(SettingsWorkspace, {
      props: {
        status: demo.status,
        mode: "live",
        theme: "light",
        locale: "zh-CN",
        autostart: false,
        minimizeToTray: true,
        bootstrap: {
          stage: "live",
          initialized: true,
          managed_running: false,
          managed_relay_running: false,
          state_dir: "/home/demo/.a2a-link",
          suggested_org: "org-demo",
          suggested_principal: "demo",
          configured_relay_url: "wss://relay.example.com",
          allow_insecure_loopback: false,
          with_local_oracle: true,
          sidecars_ready: true,
          mcp_sidecar_path: "/opt/A2A-Link/a2a-mcp",
          mcp_config_json: '{"mcpServers":{}}',
        },
        m: getMessages("zh-CN"),
        onSwitchMode: async () => {},
        onConnectManual: async () => {},
        onStopManagedNode: async () => {},
        onUnlockOrRestartNode: async () => {},
        onCopyText: async () => true,
        onSetTheme: () => {},
        onSetLocale: () => {},
        onToggleMinimizeToTray: async () => {},
        onToggleAutostart: async () => {},
      },
    });

    expect(
      screen.getByText(/请先停止当前外部运行的 a2a-node 进程/),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "启动 / 重启并应用" })).not.toBeInTheDocument();
  });
});
