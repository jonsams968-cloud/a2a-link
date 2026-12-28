import type { AuditEventRow, PendingApproval } from "../types/a2a";

export interface HumanAuditSummary {
  title: string;
  actorLabel: string;
  outcomeLabel: string;
  tone: "ok" | "warn" | "danger" | "neutral";
  category: "approval" | "policy" | "control" | "pairing";
}

export function formatRelativeTime(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const diffSec = Math.round((Date.now() - ts) / 1000);
  if (diffSec < 0) {
    return formatFutureExpiry(iso);
  }
  if (diffSec < 10) return "刚刚";
  if (diffSec < 60) return `${diffSec} 秒前`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return `${min} 分钟前`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr} 小时前`;
  return new Date(ts).toLocaleDateString("zh-CN", { month: "short", day: "numeric" });
}

export function formatFutureExpiry(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const remSec = Math.ceil((ts - Date.now()) / 1000);
  if (remSec <= 0) return "已过期";
  if (remSec < 60) return `${remSec} 秒后过期`;
  const min = Math.ceil(remSec / 60);
  if (min < 60) return `${min} 分钟后过期`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr} 小时后过期`;
  return `${Math.ceil(hr / 24)} 天后过期`;
}

export function formatApprovalSummary(item: PendingApproval): {
  callerName: string;
  actionTitle: string;
  impactSummary: string;
  riskLabel: string;
} {
  const callerName =
    item.caller_principal_id && item.caller_org_id
      ? `${item.caller_principal_id} (${item.caller_org_id})`
      : item.caller_org_id || "远端节点";

  const jobName = item.job_id || item.operation || "受控算力任务";
  const actionTitle =
    item.operation === "compute.run_job" || item.job_id
      ? `执行本机算力任务 · ${jobName}`
      : `执行跨节点操作 · ${jobName}`;

  const paramKeys = Object.keys(item.params_summary || {});
  const preview = paramKeys
    .slice(0, 3)
    .map((k) => `${k}=${JSON.stringify(item.params_summary?.[k])}`)
    .join(" · ");

  const deviceText = item.device_label || item.device || "本机执行面";
  const impactSummary = preview
    ? `将在「${deviceText}」运行（${preview}），仅签发单次绑定摘要票据`
    : `将在「${deviceText}」运行受控模板，超时或拒绝将严格 fail-closed 阻断`;

  return {
    callerName,
    actionTitle,
    impactSummary,
    riskLabel: "需单次人工授权",
  };
}

export function humanizeAuditRow(row: AuditEventRow): HumanAuditSummary {
  const ev = row.event;
  const name = ev.event_name || "unknown";
  const actor = ev.actor || {};
  const actorLabel = actor.principal_id
    ? `${actor.principal_id} · ${actor.org_id || "-"}`
    : actor.org_id || "本机控制面";

  let category: HumanAuditSummary["category"] = "policy";
  if (name.startsWith("approval.")) category = "approval";
  else if (name.startsWith("control.")) category = "control";
  else if (name.startsWith("peer.")) category = "pairing";

  const titleMap: Record<string, string> = {
    "approval.requested": "发起跨节点高危操作审批请求",
    "approval.ticket_issued": "人工确认允许一次，已签发单次票据",
    "approval.ticket_consumed": "单次审批票据已核销并开始执行",
    "approval.granted": "人工确认允许一次，签发单次票据",
    "approval.denied": "人工拒绝跨节点高危操作",
    "approval.rejected": "审批校验未通过，请求已被拒绝",
    "approval.expired": "审批超时未响应，已自动阻断",
    "approval.cancelled": "审批请求已取消",
    "approval.disconnected": "调用方断开连接，审批已自动阻断",
    "approval.queue_full": "待审批队列已满，触发保护性拒单",
    "approval.peer_revoked": "对端设备已被撤销信任，审批终止",
    "control.kill_switch_engaged": "触发紧急急停，断开 Relay 与活跃会话",
    "control.kill_switch.engaged": "触发紧急急停，断开 Relay 与活跃会话",
    "control.kill_switch_resumed": "解除急停，恢复节点连接",
    "control.kill_switch.resumed": "解除急停，恢复节点连接",
    "control.agents_updated": "更新本机 AI Agent 暴露白名单",
    "control.surfaces_updated": "更新只读共享目录白名单与配额",
    "peer.pairing.created": "生成一次性设备配对码",
    "peer.paired": "完成新设备互信配对",
    "peer.pairing.accepted": "完成新设备互信配对",
    "peer.revoked": "撤销已配对设备信任",
    "cap.invoke.succeeded": "完成远端授权能力调用",
    "cap.invoke.denied": "策略拒绝未授权能力调用",
    "policy.allow": "策略校验通过并放行请求",
    "policy.deny": "策略校验拦截请求",
  };

  const title = titleMap[name] || `节点事件 · ${name}`;

  let outcomeLabel = "已记录";
  let tone: HumanAuditSummary["tone"] = "neutral";
  if (row.receipt) {
    if (row.receipt.task_state === "succeeded") {
      outcomeLabel = "已放行";
      tone = "ok";
    } else {
      outcomeLabel = row.receipt.error_code
        ? `已阻断 (${row.receipt.error_code})`
        : "已拒绝";
      tone = "danger";
    }
  } else if (
    name.includes("ticket_issued") ||
    name.includes("ticket_consumed") ||
    name.includes("granted") ||
    name.includes("resumed") ||
    name.includes("accepted") ||
    name === "peer.paired" ||
    name.includes("updated")
  ) {
    outcomeLabel = "已确认";
    tone = "ok";
  } else if (
    name.includes("denied") ||
    name.includes("rejected") ||
    name.includes("revoked") ||
    name.includes("kill") ||
    name.includes("queue_full")
  ) {
    outcomeLabel = name.includes("kill") ? "已急停" : "已拒绝";
    tone = "danger";
  } else if (
    name.includes("requested") ||
    name.includes("expired") ||
    name.includes("disconnected") ||
    name.includes("cancelled")
  ) {
    outcomeLabel = name.includes("expired")
      ? "超时拦截"
      : name.includes("disconnected")
        ? "断连阻断"
        : name.includes("cancelled")
          ? "已取消"
          : "待确认";
    tone = "warn";
  }

  return { title, actorLabel, outcomeLabel, tone, category };
}
