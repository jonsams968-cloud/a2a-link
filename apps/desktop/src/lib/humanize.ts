import type { AppLocale, AuditEventRow, PendingApproval, StartupMode, TrustedPeer } from "../types/a2a";

export interface HumanAuditSummary {
  title: string;
  sourceName: string;
  outcomeLabel: string;
  reasonDetail?: string;
  tone: "ok" | "warn" | "danger" | "neutral";
  category: "approval" | "policy" | "control" | "pairing";
}

export interface HumanApprovalView {
  title: string;
  callerName: string;
  targetName: string;
  templateName: string;
  paramPairs: Array<{ label: string; value: string }>;
}

const KNOWN_NODE_NAMES: Record<string, { zh: string; en: string }> = {
  "org:workstation-local": { zh: "本机工作站", en: "Local Workstation" },
  "org:macbook-studio": { zh: "工作室 MacBook Pro", en: "Studio MacBook Pro" },
  "org:linux-builder": { zh: "研发台式机 Linux", en: "Build Workstation Linux" },
  "org:ipad-field": { zh: "移动终端 iPad", en: "Field iPad" },
};

const KNOWN_JOB_NAMES: Record<string, { zh: string; en: string }> = {
  "local-whisper-transcribe": { zh: "语音转写 · 会议录音", en: "Speech transcription" },
  "local-subtitle-extract": { zh: "字幕提取 · 演示视频", en: "Subtitle extraction" },
  "local-ocr-batch": { zh: "文档识别 · 批量扫描", en: "Batch document OCR" },
  "local-embedding-index": { zh: "向量索引 · 本地知识库", en: "Local embedding index" },
};

const KNOWN_PARAM_LABELS: Record<string, { zh: string; en: string }> = {
  input_clip: { zh: "音频文件", en: "Audio file" },
  input_video: { zh: "视频文件", en: "Video file" },
  model: { zh: "模型", en: "Model" },
  language: { zh: "语言", en: "Language" },
  batch_size: { zh: "批大小", en: "Batch size" },
  source_dir: { zh: "目标目录", en: "Directory" },
  format: { zh: "输出格式", en: "Format" },
};

const KNOWN_ERROR_REASONS: Record<string, { zh: string; en: string }> = {
  PATH_OUTSIDE_SURFACE_ROOT: {
    zh: "请求的目录超出了本机允许的只读共享范围",
    en: "Requested path is outside the allowed read-only folders",
  },
  USER_DENIED: {
    zh: "本机操作员手动拒绝了本次请求",
    en: "Denied manually by the local operator",
  },
  APPROVAL_EXPIRED: {
    zh: "等待人工确认超时，系统自动阻断执行",
    en: "Timed out waiting for approval and blocked automatically",
  },
  PEER_REVOKED: {
    zh: "来源设备已被移出信任列表",
    en: "Source device was removed from trusted peers",
  },
  KILL_SWITCH_ACTIVE: {
    zh: "节点正处于暂停状态",
    en: "Node is currently paused",
  },
};

export function formatNodeDisplayName(
  orgId: string | undefined,
  principalId: string | undefined,
  locale: AppLocale,
): string {
  if (orgId && KNOWN_NODE_NAMES[orgId]) {
    return locale === "en" ? KNOWN_NODE_NAMES[orgId].en : KNOWN_NODE_NAMES[orgId].zh;
  }
  const cleanPrincipal = principalId && principalId.toLowerCase() !== "dick" ? principalId : "";
  if (cleanPrincipal) return cleanPrincipal;
  if (orgId) return orgId.replace(/^org:/, "");
  return locale === "en" ? "Local node" : "本机节点";
}

export const DEFAULT_LOCAL_RELAY_URL = "ws://127.0.0.1:9000";

export function isLoopbackRelayUrl(raw: string | undefined): boolean {
  if (!raw) return false;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== "ws:") return false;
    const host = parsed.hostname.toLowerCase();
    return host === "127.0.0.1" || host === "[::1]" || host === "::1" || host === "localhost";
  } catch {
    return false;
  }
}

export function inferRelayMode(
  relayUrl: string | undefined,
  managedRelayRunning = false,
  configuredRelayMode?: StartupMode,
): StartupMode {
  const trimmed = relayUrl?.trim();
  if (!trimmed) {
    return configuredRelayMode ?? "local_quickstart";
  }
  if (isLoopbackRelayUrl(trimmed)) {
    if (managedRelayRunning) {
      return "local_quickstart";
    }
    if (configuredRelayMode) {
      return configuredRelayMode;
    }
    return trimmed === DEFAULT_LOCAL_RELAY_URL ? "local_quickstart" : "cross_device";
  }
  return "cross_device";
}

export function formatRelayHost(relayUrl: string | undefined): string {
  if (!relayUrl?.trim()) return "-";
  try {
    const parsed = new URL(relayUrl.trim());
    return parsed.host || relayUrl.trim();
  } catch {
    return relayUrl.trim();
  }
}

export function formatPeerDisplayName(peer: TrustedPeer, locale: AppLocale): string {
  return formatNodeDisplayName(peer.org_id, peer.principal_id, locale);
}

export function formatClockTime(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const d = new Date(ts);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

export function formatRelativeTime(iso: string, locale: AppLocale): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const diffSec = Math.round((Date.now() - ts) / 1000);
  if (diffSec < 0) return formatFutureExpiry(iso, locale);
  if (diffSec < 15) return locale === "en" ? "just now" : "刚刚";
  if (diffSec < 60) return locale === "en" ? `${diffSec}s ago` : `${diffSec} 秒前`;
  const min = Math.floor(diffSec / 60);
  if (min < 60) return locale === "en" ? `${min}m ago` : `${min} 分钟前`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return locale === "en" ? `${hr}h ago` : `${hr} 小时前`;
  return new Date(ts).toLocaleDateString(locale === "en" ? "en-US" : "zh-CN", {
    month: "short",
    day: "numeric",
  });
}

export function formatFutureExpiry(iso: string, locale: AppLocale): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  const remSec = Math.ceil((ts - Date.now()) / 1000);
  if (remSec <= 0) return locale === "en" ? "expired" : "已过期";
  if (remSec < 60) return locale === "en" ? `${remSec}s left` : `${remSec} 秒后过期`;
  const min = Math.ceil(remSec / 60);
  if (min < 60) return locale === "en" ? `${min}m left` : `${min} 分钟后过期`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return locale === "en" ? `${hr}h left` : `${hr} 小时后过期`;
  const days = Math.ceil(hr / 24);
  return locale === "en" ? `${days}d left` : `${days} 天后过期`;
}

export function formatCountdown(remainingMs: number): string {
  const sec = Math.max(0, Math.ceil(remainingMs / 1000));
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

export function formatApprovalView(item: PendingApproval, locale: AppLocale): HumanApprovalView {
  const jobId = item.job_id || item.operation || "task";
  const knownJob = KNOWN_JOB_NAMES[jobId];
  const title = knownJob
    ? locale === "en"
      ? knownJob.en
      : knownJob.zh
    : locale === "en"
      ? `Run ${jobId}`
      : `运行任务 · ${jobId}`;

  const callerName = formatNodeDisplayName(item.caller_org_id, item.caller_principal_id, locale);
  const targetName = item.device_label || item.device || (locale === "en" ? "Local runner" : "本机算力环境");

  const paramPairs: Array<{ label: string; value: string }> = [];
  for (const [k, v] of Object.entries(item.params_summary || {})) {
    const knownParam = KNOWN_PARAM_LABELS[k];
    const label = knownParam ? (locale === "en" ? knownParam.en : knownParam.zh) : k;
    let value = typeof v === "string" ? v : JSON.stringify(v);
    if (k === "language" && value === "zh") {
      value = locale === "en" ? "Chinese" : "中文";
    } else if (k === "language" && value === "en") {
      value = locale === "en" ? "English" : "英文";
    }
    paramPairs.push({ label, value });
  }

  return {
    title,
    callerName,
    targetName,
    templateName: jobId,
    paramPairs,
  };
}

export function humanizeAuditRow(row: AuditEventRow, locale: AppLocale): HumanAuditSummary {
  const ev = row.event;
  const name = ev.event_name || "unknown";
  const actor = ev.actor || {};
  const sourceName = formatNodeDisplayName(actor.org_id, actor.principal_id, locale);

  let category: HumanAuditSummary["category"] = "policy";
  if (name.startsWith("approval.")) category = "approval";
  else if (name.startsWith("control.")) category = "control";
  else if (name.startsWith("peer.")) category = "pairing";

  const titlesZh: Record<string, string> = {
    "approval.requested": "收到跨设备审批请求",
    "approval.ticket_issued": "已允许本次执行",
    "approval.ticket_consumed": "已核销单次许可并开始运行",
    "approval.granted": "已允许本次执行",
    "approval.denied": "已拒绝跨设备请求",
    "approval.rejected": "校验未通过，拒绝请求",
    "approval.expired": "确认超时，自动阻断请求",
    "approval.cancelled": "请求已取消",
    "approval.disconnected": "来源设备断开，终止请求",
    "approval.queue_full": "审批队列已满，拒收新请求",
    "approval.peer_revoked": "设备信任已撤销，终止请求",
    "control.kill_switch_engaged": "暂停节点",
    "control.kill_switch.engaged": "暂停节点",
    "control.kill_switch_resumed": "恢复节点连接",
    "control.kill_switch.resumed": "恢复节点连接",
    "control.agents_updated": "更新本机 AI 助手策略",
    "control.surfaces_updated": "更新只读共享目录与配额",
    "peer.pairing.created": "生成一次性配对码",
    "peer.paired": "完成新设备配对",
    "peer.pairing.accepted": "完成新设备配对",
    "peer.revoked": "撤销设备信任",
    "cap.invoke.succeeded": "完成授权能力调用",
    "cap.invoke.denied": "拦截越界能力调用",
    "policy.allow": "策略检查通过",
    "policy.deny": "策略检查拦截请求",
  };

  const titlesEn: Record<string, string> = {
    "approval.requested": "Approval requested by remote device",
    "approval.ticket_issued": "Approved once and issued ticket",
    "approval.ticket_consumed": "Single-use ticket consumed",
    "approval.granted": "Approved once and issued ticket",
    "approval.denied": "Remote request denied",
    "approval.rejected": "Request rejected by verification",
    "approval.expired": "Approval timed out and blocked",
    "approval.cancelled": "Approval request cancelled",
    "approval.disconnected": "Caller disconnected; request cancelled",
    "approval.queue_full": "Approval queue full; request rejected",
    "approval.peer_revoked": "Caller trust revoked; request stopped",
    "control.kill_switch_engaged": "Node paused",
    "control.kill_switch.engaged": "Node paused",
    "control.kill_switch_resumed": "Node connection resumed",
    "control.kill_switch.resumed": "Node connection resumed",
    "control.agents_updated": "Updated local AI agent policy",
    "control.surfaces_updated": "Updated read-only folders and limits",
    "peer.pairing.created": "Generated one-time pairing code",
    "peer.paired": "Completed device pairing",
    "peer.pairing.accepted": "Completed device pairing",
    "peer.revoked": "Revoked device trust",
    "cap.invoke.succeeded": "Authorized capability call completed",
    "cap.invoke.denied": "Blocked out-of-scope capability call",
    "policy.allow": "Policy check passed",
    "policy.deny": "Blocked by local policy",
  };

  const title =
    (locale === "en" ? titlesEn[name] : titlesZh[name]) ||
    (locale === "en" ? `Node event (${name})` : `节点记录 · ${name}`);

  let outcomeLabel = locale === "en" ? "Recorded" : "已记录";
  let tone: HumanAuditSummary["tone"] = "neutral";
  let reasonDetail: string | undefined;

  if (row.receipt) {
    if (row.receipt.task_state === "succeeded") {
      outcomeLabel = locale === "en" ? "Allowed" : "已放行";
      tone = "ok";
    } else {
      outcomeLabel = locale === "en" ? "Blocked" : "已阻断";
      tone = "danger";
      if (row.receipt.error_code) {
        const mapped = KNOWN_ERROR_REASONS[row.receipt.error_code];
        reasonDetail = mapped
          ? locale === "en"
            ? mapped.en
            : mapped.zh
          : row.receipt.error_code;
      }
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
    outcomeLabel = locale === "en" ? "Completed" : "已完成";
    tone = "ok";
  } else if (
    name.includes("denied") ||
    name.includes("rejected") ||
    name.includes("revoked") ||
    name.includes("kill") ||
    name.includes("queue_full")
  ) {
    outcomeLabel = name.includes("kill")
      ? locale === "en"
        ? "Paused"
        : "已暂停"
      : locale === "en"
        ? "Blocked"
        : "已拦截";
    tone = "danger";
  } else if (
    name.includes("requested") ||
    name.includes("expired") ||
    name.includes("disconnected") ||
    name.includes("cancelled")
  ) {
    outcomeLabel = name.includes("expired")
      ? locale === "en"
        ? "Timed out"
        : "已超时"
      : name.includes("disconnected")
        ? locale === "en"
          ? "Disconnected"
          : "已断开"
        : name.includes("cancelled")
          ? locale === "en"
            ? "Cancelled"
            : "已取消"
          : locale === "en"
            ? "Pending"
            : "待确认";
    tone = "warn";
  }

  return { title, sourceName, outcomeLabel, reasonDetail, tone, category };
}
