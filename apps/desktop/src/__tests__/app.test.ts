import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/svelte";
import App from "../App.svelte";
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
    await fireEvent.click(screen.getByRole("button", { name: "紧急急停" }));
    expect(await screen.findByText("已开启紧急急停，远端调用全部阻断")).toBeInTheDocument();

    // Resume node
    await fireEvent.click(screen.getAllByRole("button", { name: "恢复连接" })[0]);
    await waitFor(() => {
      expect(screen.queryByText("已开启紧急急停，远端调用全部阻断")).not.toBeInTheDocument();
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
});
