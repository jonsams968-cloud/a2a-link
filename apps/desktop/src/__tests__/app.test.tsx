import { describe, expect, it } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import App from "../App";
import { encodeQrSvgData } from "../lib/qr";
import { formatFutureExpiry, humanizeAuditRow } from "../lib/humanize";

describe("QR encoder", () => {
  it("encodes pairing strings into valid SVG path geometry", () => {
    const res = encodeQrSvgData("a2a-pair-v1.demo.test-code-123");
    expect(res).not.toBeNull();
    expect(res!.size).toBeGreaterThan(21);
    expect(res!.path.startsWith("M")).toBe(true);
  });
});

describe("Audit humanizer", () => {
  it("maps approval and kill switch events into concise Chinese summaries", () => {
    const res = humanizeAuditRow({
      sequence: 1,
      event: {
        event_name: "approval.ticket_issued",
        occurred_at: new Date().toISOString(),
        actor: { org_id: "org:macbook", principal_id: "alice" },
      },
      receipt: { task_state: "succeeded" },
    });
    expect(res.tone).toBe("ok");
    expect(res.title).toContain("允许一次");

    const kill = humanizeAuditRow({
      sequence: 2,
      event: {
        event_name: "control.kill_switch_engaged",
        occurred_at: new Date().toISOString(),
        actor: { org_id: "org:local" },
      },
    });
    expect(kill.tone).toBe("danger");
    expect(kill.outcomeLabel).toBe("已急停");
  });

  it("formats future expiry timestamps as countdown instead of 刚刚", () => {
    const fiveMinLater = new Date(Date.now() + 5 * 60_000).toISOString();
    expect(formatFutureExpiry(fiveMinLater)).toContain("分钟后过期");
  });
});

describe("A2A-Link Desktop IA & Interactive Flows", () => {
  it("renders approval home, allows Y/N decision, opens pair modal QR, and switches to audit trace", async () => {
    render(<App />);

    // Default view: Approvals & Activity with pending demo ApprovalCard
    expect(await screen.findByText(/待审批操作/)).toBeInTheDocument();
    expect(screen.getByText(/执行本机算力任务/)).toBeInTheDocument();

    // Technical details are collapsed by default
    expect(screen.queryByText(/request_hash:/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /技术详情 \/ 原始载荷/ }));
    expect(screen.getByText(/request_hash:/)).toBeInTheDocument();

    // Approve once via button
    fireEvent.click(screen.getByRole("button", { name: /允许一次/ }));

    // Empty state + recent 3 activities appear after approval collapses
    await waitFor(() => {
      expect(screen.getByText(/节点安全守护中/)).toBeInTheDocument();
    });

    // Navigate to Devices & Trust and open Pair Modal with QR code
    fireEvent.click(screen.getByRole("button", { name: /设备与信任/ }));
    expect(await screen.findByText(/已配对设备与信任列表/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /配对新设备/ }));
    fireEvent.click(screen.getByRole("button", { name: /生成一次性配对码/ }));
    expect(await screen.findByRole("img", { name: /设备配对二维码/ })).toBeInTheDocument();

    // Close modal and check Local Capabilities
    fireEvent.click(screen.getByRole("button", { name: "关闭" }));
    fireEvent.click(screen.getByRole("button", { name: /本机能力/ }));
    expect(await screen.findByText(/AI Agent 接入/)).toBeInTheDocument();
    expect(screen.getByText(/只读共享目录/)).toBeInTheDocument();
    expect(screen.getByText(/受控算力任务/)).toBeInTheDocument();

    // Navigate to Audit & Settings and verify Trace + Settings tabs
    fireEvent.click(screen.getByRole("button", { name: /审计与设置/ }));
    expect(await screen.findByText(/签名链完整/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /节点与外观设置/ }));
    expect(await screen.findByText(/运行模式与本机节点连接/)).toBeInTheDocument();

    // Verify node diagnostics are collapsed by default and expand on click
    expect(screen.queryByText(/Key Fingerprint:/)).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /节点详情与底层诊断参数/ }));
    expect(screen.getByText(/Key Fingerprint:/)).toBeInTheDocument();

    // Verify theme toggle switches .dark class on documentElement
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: /深空暗色/ }));
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });

  it("supports Kill Switch full-width alert and Command Palette shortcut", async () => {
    render(<App />);
    expect(await screen.findByText(/待审批操作/)).toBeInTheDocument();

    // Trigger Kill Switch
    fireEvent.click(screen.getByRole("button", { name: /紧急急停/ }));
    expect(await screen.findByText(/节点处于紧急急停状态/)).toBeInTheDocument();

    // Resume node
    fireEvent.click(screen.getByRole("button", { name: /恢复节点连接/ }));
    await waitFor(() => {
      expect(screen.queryByText(/节点处于紧急急停状态/)).not.toBeInTheDocument();
    });

    // Open Command Palette via Ctrl+K and confirm Y shortcut does NOT fire behind overlay
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(await screen.findByPlaceholderText(/输入指令、页面或操作/)).toBeInTheDocument();
    fireEvent.keyDown(window, { key: "y" });
    expect(screen.getByText(/待审批操作/)).toBeInTheDocument();
  });
});
