import type { AppLocale, AuditEventRow, PendingApproval, StartupMode, TrustedPeer } from "../types/a2a";

export interface HumanAuditSummary {
  title: string;
  description: string;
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

const KNOWN_PARAM_LABELS: Record<string, { zh: string; en: string }> = {
  op: { zh: "操作类型", en: "Operation" },
  path: { zh: "目标路径", en: "Path" },
  agent: { zh: "AI 助手", en: "Agent" },
  prompt: { zh: "任务指令", en: "Prompt" },
  workdir: { zh: "工作目录", en: "Working directory" },
  query: { zh: "查询内容", en: "Query" },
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
  PEER_REVOKED: {
    zh: "来源设备已被移出信任列表",
    en: "Source device was removed from trusted peers",
  },
  KILL_SWITCH_ACTIVE: {
    zh: "节点正处于暂停状态",
    en: "Node is currently paused",
  },
  ID_REVOCATION_STATE_STALE: {
    zh: "对端吊销状态已过期或未通过实时校验，系统拒绝放行",
    en: "Peer revocation status is stale or could not be verified",
  },
  ID_UNKNOWN_PRINCIPAL: {
    zh: "未能识别请求的发起身份",
    en: "Requesting principal is not recognized",
  },
  ID_KEY_REVOKED: {
    zh: "对端签名密钥已被吊销",
    en: "Peer signing key has been revoked",
  },
  ID_SUBJECT_REVOKED: {
    zh: "请求主体已被撤销信任",
    en: "Requesting subject has been revoked",
  },
  ID_CROSS_ORG_AUTHORITY_DENIED: {
    zh: "跨设备越权校验未通过",
    en: "Cross-device authority check was denied",
  },
  POLICY_DENIED: {
    zh: "不符合本机安全策略或超出授权范围，请求被拦截",
    en: "Blocked because the request violates local security policy or scope",
  },
  ENV_DEADLINE_EXCEEDED: {
    zh: "任务执行超过允许的时长上限，系统已自动终止",
    en: "Execution exceeded the timeout limit and was stopped automatically",
  },
  ENV_PAYLOAD_TOO_LARGE: {
    zh: "请求或返回内容超出设定的字节上限",
    en: "Request or output exceeded the configured size limit",
  },
  ENV_PAYLOAD_INVALID: {
    zh: "请求参数格式无效或未通过校验",
    en: "Request parameters are invalid or malformed",
  },
  ENV_EXPIRED: {
    zh: "请求消息已超过有效期",
    en: "Request envelope has expired",
  },
  ENV_INVALID_SIGNATURE: {
    zh: "消息签名校验失败，请求被丢弃",
    en: "Envelope signature verification failed",
  },
  ENV_REPLAY_DETECTED: {
    zh: "检测到重复提交的请求消息，已拦截防重放",
    en: "Duplicate or replayed request detected and blocked",
  },
  ENV_RATE_LIMITED: {
    zh: "请求过于频繁，触发本机限流保护",
    en: "Too many requests; local rate limit applied",
  },
  ENV_NETWORK_MISMATCH: {
    zh: "对端所属网络标识与本机不一致",
    en: "Peer network ID does not match this node",
  },
  CAP_NOT_YET_VALID: {
    zh: "授权凭证尚未到生效时间",
    en: "Capability grant is not valid yet",
  },
  CAP_EXPIRED: {
    zh: "授权凭证已过期，请重新发起授权",
    en: "Capability grant has expired",
  },
  CAP_REVOKED: {
    zh: "对应的授权凭证已被撤销",
    en: "Capability grant has been revoked",
  },
  CAP_NOT_FOUND: {
    zh: "未找到请求对应的本机能力授权",
    en: "Requested capability grant was not found",
  },
  CAP_INVALID_SIGNATURE: {
    zh: "授权凭证签名校验失败",
    en: "Capability grant signature is invalid",
  },
  CAP_RESOURCE_DENIED: {
    zh: "无权访问目标资源",
    en: "Access to the requested resource is denied",
  },
  CAP_ACTION_DENIED: {
    zh: "当前授权不允许执行该操作",
    en: "Requested action is not permitted by this grant",
  },
  CAP_ALREADY_CONSUMED: {
    zh: "单次授权凭证已被使用，无法重复执行",
    en: "Single-use capability grant has already been consumed",
  },
  APPROVAL_REQUIRED: {
    zh: "该高敏操作需要本机操作员单次确认",
    en: "This sensitive action requires single-use local approval",
  },
  APPROVAL_EXPIRED: {
    zh: "等待人工确认超时，系统自动阻断执行",
    en: "Timed out waiting for approval and blocked automatically",
  },
  APPROVAL_ALREADY_CONSUMED: {
    zh: "本次审批许可已使用，不能重复生效",
    en: "Approval ticket was already consumed",
  },
  APPROVAL_REVOKED: {
    zh: "审批请求已被撤销",
    en: "Approval request was revoked",
  },
  APPROVAL_DIGEST_MISMATCH: {
    zh: "执行参数与已批准内容不一致，已自动拦截",
    en: "Execution parameters did not match the approved request",
  },
  APPROVAL_TOCTOU_DETECTED: {
    zh: "检测到审批后参数发生变化，已自动阻断",
    en: "Parameter change detected after approval; execution blocked",
  },
};

const NORMALIZED_ERROR_REASONS: Record<string, { zh: string; en: string }> = Object.fromEntries(
  Object.entries(KNOWN_ERROR_REASONS).map(([key, val]) => [
    key.replace(/[^a-z0-9]/gi, "").toUpperCase(),
    val,
  ]),
);

export function resolveErrorReason(errorCode: string | undefined, locale: AppLocale): string | undefined {
  if (!errorCode) return undefined;
  const normalized = errorCode.replace(/[^a-z0-9]/gi, "").toUpperCase();
  const mapped = KNOWN_ERROR_REASONS[errorCode] ?? NORMALIZED_ERROR_REASONS[normalized];
  if (mapped) {
    return locale === "en" ? mapped.en : mapped.zh;
  }
  return locale === "en"
    ? "Request was blocked by local security verification"
    : "请求未通过本机安全校验，已被拦截";
}

interface BilingualCopy {
  zh: { title: string; description: string };
  en: { title: string; description: string };
}

const AUDIT_EVENT_COPY: Record<string, BilingualCopy> = {
  "node.setup": {
    zh: {
      title: "初始化本机节点",
      description: "完成本机加密身份与节点基础配置初始化。",
    },
    en: {
      title: "Initialized local node",
      description: "Created local cryptographic identity and saved node configuration.",
    },
  },
  "cap.grant_issued": {
    zh: {
      title: "签发临时访问凭证",
      description: "为已信任的对端设备签发了受限范围的一次性/短期访问凭证。",
    },
    en: {
      title: "Issued capability grant",
      description: "Issued a scoped capability grant for a trusted peer request.",
    },
  },
  "policy.decision_recorded": {
    zh: {
      title: "完成访问安全检查",
      description: "节点已对本次访问请求完成身份、权限与本地策略核验。",
    },
    en: {
      title: "Completed access policy check",
      description: "Verified caller identity, capability grant, and local security policy.",
    },
  },
  "task.completed": {
    zh: {
      title: "完成受控任务",
      description: "在本地隔离环境中完成受控任务并返回执行回执。",
    },
    en: {
      title: "Completed controlled task",
      description: "Finished the controlled task in an isolated environment and recorded its receipt.",
    },
  },
  "approval.requested": {
    zh: {
      title: "收到跨设备审批请求",
      description: "远端设备请求调用本机受控能力，等待你单次确认。",
    },
    en: {
      title: "Approval requested by remote device",
      description: "A remote peer requested access to a guarded local capability.",
    },
  },
  "approval.ticket_issued": {
    zh: {
      title: "已允许本次执行",
      description: "你已确认并签发单次执行许可，仅对本次参数生效。",
    },
    en: {
      title: "Approved once and issued ticket",
      description: "Issued a single-use approval ticket bound to these exact parameters.",
    },
  },
  "approval.ticket_consumed": {
    zh: {
      title: "已核销单次许可并开始运行",
      description: "单次执行许可已被核销作废，受控任务开始在沙箱中运行。",
    },
    en: {
      title: "Single-use ticket consumed",
      description: "Consumed the single-use approval ticket and started execution.",
    },
  },
  "approval.granted": {
    zh: {
      title: "已允许本次执行",
      description: "你已批准该次跨设备调用请求。",
    },
    en: {
      title: "Approved once and issued ticket",
      description: "Approved this cross-device request once.",
    },
  },
  "approval.denied": {
    zh: {
      title: "已拒绝跨设备请求",
      description: "你手动拒绝了本次请求，未向远端开放任何本地能力。",
    },
    en: {
      title: "Remote request denied",
      description: "You manually denied this request; no local action was run.",
    },
  },
  "approval.rejected": {
    zh: {
      title: "校验未通过，拒绝请求",
      description: "审批凭据与请求参数或来源不匹配，系统已自动拒收。",
    },
    en: {
      title: "Request rejected by verification",
      description: "Approval ticket verification failed and the request was rejected.",
    },
  },
  "approval.expired": {
    zh: {
      title: "确认超时，自动阻断请求",
      description: "在有效期内未收到人工确认，系统已安全拦截该请求。",
    },
    en: {
      title: "Approval timed out and blocked",
      description: "No confirmation arrived before the deadline; the request was blocked.",
    },
  },
  "approval.cancelled": {
    zh: {
      title: "审批请求已取消",
      description: "该待确认请求在执行前已被取消。",
    },
    en: {
      title: "Approval request cancelled",
      description: "The pending approval request was cancelled before execution.",
    },
  },
  "approval.disconnected": {
    zh: {
      title: "来源设备断开，终止请求",
      description: "发起请求的对端设备已断开连接，待审批项自动结束。",
    },
    en: {
      title: "Caller disconnected; request stopped",
      description: "The requesting peer disconnected while waiting for approval.",
    },
  },
  "approval.queue_full": {
    zh: {
      title: "审批队列已满，拒收新请求",
      description: "待处理审批数量已达上限，为保护本机已拒绝新请求。",
    },
    en: {
      title: "Approval queue full; request rejected",
      description: "Pending approval queue reached capacity and rejected the new request.",
    },
  },
  "approval.peer_revoked": {
    zh: {
      title: "设备信任已撤销，终止请求",
      description: "来源设备已被移出信任列表，相关审批请求立即终止。",
    },
    en: {
      title: "Caller trust revoked; request stopped",
      description: "Source peer was revoked from trusted devices and its pending request stopped.",
    },
  },
  "control.kill_switch_engaged": {
    zh: {
      title: "暂停节点",
      description: "已手动暂停节点中继连接并断开所有活跃远端会话。",
    },
    en: {
      title: "Node paused",
      description: "Paused relay traffic and closed all active remote sessions.",
    },
  },
  "control.kill_switch.engaged": {
    zh: {
      title: "暂停节点",
      description: "已手动暂停节点中继连接并断开所有活跃远端会话。",
    },
    en: {
      title: "Node paused",
      description: "Paused relay traffic and closed all active remote sessions.",
    },
  },
  "control.kill_switch_resumed": {
    zh: {
      title: "恢复节点连接",
      description: "节点已退出暂停状态，恢复正常的跨设备安全协同。",
    },
    en: {
      title: "Node connection resumed",
      description: "Resumed normal relay connectivity and policy checks.",
    },
  },
  "control.kill_switch.resumed": {
    zh: {
      title: "恢复节点连接",
      description: "节点已退出暂停状态，恢复正常的跨设备安全协同。",
    },
    en: {
      title: "Node connection resumed",
      description: "Resumed normal relay connectivity and policy checks.",
    },
  },
  "control.agents_updated": {
    zh: {
      title: "更新本机 AI 助手策略",
      description: "已更新允许远端调用的本机 AI 助手列表或工作目录。",
    },
    en: {
      title: "Updated local AI agent policy",
      description: "Updated the allowlisted local AI agents or working directory.",
    },
  },
  "control.surfaces_updated": {
    zh: {
      title: "更新只读共享目录与配额",
      description: "已更新本机允许远端只读访问的文件夹白名单或资源限制。",
    },
    en: {
      title: "Updated read-only folders and limits",
      description: "Updated the shared read-only folders or worker output/timeout limits.",
    },
  },
  "peer.pairing.created": {
    zh: {
      title: "生成一次性配对码",
      description: "创建了有时效的一次性配对码，用于添加新的可信设备。",
    },
    en: {
      title: "Generated one-time pairing code",
      description: "Created a time-limited pairing code for a new trusted device.",
    },
  },
  "peer.paired": {
    zh: {
      title: "完成新设备配对",
      description: "已验证签名并把新设备加入本机信任列表。",
    },
    en: {
      title: "Completed device pairing",
      description: "Verified signatures and added the peer to trusted devices.",
    },
  },
  "peer.pairing.accepted": {
    zh: {
      title: "完成新设备配对",
      description: "已导入对端配对码并建立双向签名信任。",
    },
    en: {
      title: "Completed device pairing",
      description: "Accepted the peer pairing code and established mutual trust.",
    },
  },
  "peer.revoked": {
    zh: {
      title: "撤销设备信任",
      description: "已将该设备移出信任列表，后续远端请求将被拒绝。",
    },
    en: {
      title: "Revoked device trust",
      description: "Removed the device from trusted peers and invalidated its access.",
    },
  },
  "peer.policy_updated": {
    zh: {
      title: "更新对端圈层与访问策略",
      description: "已实时更新该对端的信任圈层、允许面与审批模式。",
    },
    en: {
      title: "Updated peer trust circle & ACL",
      description: "Live-updated the peer's trust circle, allowed surfaces, and approval mode.",
    },
  },
  "knock.received": {
    zh: {
      title: "收到陌生访客敲门",
      description: "有外部节点通过公开名片发起敲门请求，等待你决定是否放行。",
    },
    en: {
      title: "Stranger doorbell knock received",
      description: "An external node knocked via your public agent card and awaits disposition.",
    },
  },
  "knock.reject": {
    zh: {
      title: "已拒绝陌生敲门",
      description: "已拒绝本次敲门请求，未授予任何访问权限。",
    },
    en: {
      title: "Rejected stranger knock",
      description: "Declined the knock request without granting any access.",
    },
  },
  "knock.rejected": {
    zh: {
      title: "拦截无效或关闭状态的敲门",
      description: "门铃未开启、触发冷却限流或请求面未公开，已拦截敲门。",
    },
    en: {
      title: "Blocked knock request",
      description: "Doorbell is disabled, rate-limited, or target surface is not public.",
    },
  },
  "knock.block": {
    zh: {
      title: "拉黑陌生访客公钥",
      description: "已永久拉黑该访客公钥指纹，后续敲门将静默拦截。",
    },
    en: {
      title: "Blocked stranger public key",
      description: "Permanently blocked the visitor's key fingerprint; future knocks are silently dropped.",
    },
  },
  "knock.allow_guest_once": {
    zh: {
      title: "签发单次临时访客票据",
      description: "已授予该访客针对单一公开面的单次短时效访问权限，用完自动回收。",
    },
    en: {
      title: "Issued single-use guest ticket",
      description: "Granted one-time bounded access to the requested public surface; auto-reclaimed after use.",
    },
  },
  "knock.promote_friend": {
    zh: {
      title: "升级访客为朋友",
      description: "已将该访客升级至朋友圈并立即生效限权访问策略。",
    },
    en: {
      title: "Promoted visitor to Friend",
      description: "Promoted the visitor to the Friend circle with an explicit scoped ACL policy.",
    },
  },
  "egress.blocked": {
    zh: {
      title: "出站代理拦截非法网络访问",
      description: "内置本地受控出站代理已拦截指向局域网、回环地址或非白名单域名的出站请求。",
    },
    en: {
      title: "Egress proxy blocked outbound request",
      description: "Built-in local egress proxy blocked a LAN, loopback, SSRF, or non-allowlisted domain target.",
    },
  },
  "drop.created": {
    zh: {
      title: "创建一次性加密盲投递槽",
      description: "在本地隔离中转目录中分配了绑定发起方身份的一次性加密投递槽。",
    },
    en: {
      title: "Created sealed drop slot",
      description: "Allocated an owner-bound one-time encrypted drop slot in the isolated local drop directory.",
    },
  },
  "drop.claimed": {
    zh: {
      title: "发起方已核验并提取密文",
      description: "已验证发起方归属与密文哈希并完成盲投递槽取件。",
    },
    en: {
      title: "Sealed drop claimed by owner",
      description: "Verified owner identity and ciphertext digest and delivered the sealed payload.",
    },
  },
  "drop.deleted": {
    zh: {
      title: "销毁本地加密盲投递槽",
      description: "已清除中转目录中的密文文件并回收存储配额。",
    },
    en: {
      title: "Deleted sealed drop slot",
      description: "Purged ciphertext from local drop storage and reclaimed quota.",
    },
  },
  "transfer.completed": {
    zh: {
      title: "完成跨节点高速传输",
      description: "原生传输面已完成拉取、流式 AEAD 加密投递与哈希核验。",
    },
    en: {
      title: "Completed cross-node transfer",
      description: "Native transfer engine completed fetch, streaming AEAD encryption, and hash verification.",
    },
  },
  "transfer.failed": {
    zh: {
      title: "跨节点传输失败",
      description: "高速传输任务因校验失败、超时或网络受阻而终止。",
    },
    en: {
      title: "Cross-node transfer failed",
      description: "Transfer stopped due to policy denial, timeout, or upstream error.",
    },
  },
  "job.cancelled": {
    zh: {
      title: "取消跨节点异步任务",
      description: "已终止异步长任务并释放相关子进程与文件句柄。",
    },
    en: {
      title: "Cancelled async job",
      description: "Terminated the long-running async job and released its resources.",
    },
  },
  "control.doorbell_updated": {
    zh: {
      title: "更新对外名片与门铃设置",
      description: "已保存陌生人门铃开关、公开面列表或拉黑名单配置。",
    },
    en: {
      title: "Updated public card & doorbell settings",
      description: "Saved stranger doorbell toggle, public surfaces, or blocklist changes.",
    },
  },
  "control.controlled_agents_updated": {
    zh: {
      title: "更新通用受控操控面策略",
      description: "已保存隔离操控 Profile、域名白名单与本地出站代理护栏策略。",
    },
    en: {
      title: "Updated controlled agent profiles",
      description: "Saved isolated controlled agent profiles, allowed domains, and local egress proxy rules.",
    },
  },
  "control.transfer_updated": {
    zh: {
      title: "更新高速传输面配额",
      description: "已更新原生高速传输面开关、单任务体积上限与并发限制。",
    },
    en: {
      title: "Updated high-speed transfer settings",
      description: "Updated native transfer surface toggle, size caps, and concurrency limits.",
    },
  },
  "control.storage_drop_updated": {
    zh: {
      title: "更新本地存储中转面配置",
      description: "已更新隔离中转根目录、总空间上限、单槽上限与默认过期时间。",
    },
    en: {
      title: "Updated local storage drop settings",
      description: "Updated isolated drop root directory, space quotas, and default TTL.",
    },
  },
  "cap.invoke.succeeded": {
    zh: {
      title: "完成授权能力调用",
      description: "已完成一次已授权的本机能力调用。",
    },
    en: {
      title: "Authorized capability call completed",
      description: "Completed an authorized local capability invocation.",
    },
  },
  "cap.invoke.denied": {
    zh: {
      title: "拦截越界能力调用",
      description: "请求超出本机授权范围，已被安全边界拦截。",
    },
    en: {
      title: "Blocked out-of-scope capability call",
      description: "Blocked a capability call that exceeded allowed scope.",
    },
  },
  "policy.allow": {
    zh: {
      title: "策略检查通过",
      description: "请求符合本地安全策略，允许继续执行。",
    },
    en: {
      title: "Policy check passed",
      description: "Request satisfied local security policy.",
    },
  },
  "policy.deny": {
    zh: {
      title: "策略检查拦截请求",
      description: "本地安全策略未放行本次请求。",
    },
    en: {
      title: "Blocked by local policy",
      description: "Request was denied by local security policy.",
    },
  },
  "policy.aggregate_impact": {
    zh: {
      title: "触发影响范围安全检查",
      description: "系统对高影响操作的累计风险进行了安全核查。",
    },
    en: {
      title: "Checked aggregate impact policy",
      description: "Evaluated cumulative impact safeguards for a guarded action.",
    },
  },
  "policy.bounded_preauth_used": {
    zh: {
      title: "使用受限预授权额度",
      description: "在预设安全额度内放行了本次受控调用。",
    },
    en: {
      title: "Used bounded pre-authorization",
      description: "Allowed a controlled call within pre-authorized safety bounds.",
    },
  },
};

export function formatNodeDisplayName(
  orgId: string | undefined,
  principalId: string | undefined,
  locale: AppLocale,
): string {
  const cleanPrincipal = principalId?.trim() || "";
  if (cleanPrincipal) return cleanPrincipal;
  if (orgId) return orgId.replace(/^org:/, "");
  return locale === "en" ? "Local node" : "本机节点";
}

export function formatAgentVersion(version: string | undefined): string {
  const trimmed = version?.trim() || "";
  if (!trimmed) return "";
  return /^\d/.test(trimmed) ? `v${trimmed}` : trimmed;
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
  if (peer.metadata?.label?.trim()) return peer.metadata.label.trim();
  return formatNodeDisplayName(peer.org_id, peer.principal_id, locale);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 100 || idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`;
}

export function formatSpeed(bps: number): string {
  if (!Number.isFinite(bps) || bps <= 0) return "0 B/s";
  return `${formatBytes(bps)}/s`;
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

export function formatDateTime(iso: string, locale: AppLocale): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  return new Date(ts).toLocaleString(locale === "en" ? "en-US" : "zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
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
  let title: string;
  if (item.job_id) {
    title = locale === "en" ? `Controlled task · ${item.job_id}` : `受控任务 · ${item.job_id}`;
  } else if (item.operation === "agent.ask" || item.operation === "agent.run") {
    title = locale === "en" ? "Invoke local AI agent" : "调用本机 AI 助手";
  } else if (item.operation === "resource.read") {
    title = locale === "en" ? "Read shared local folder" : "访问本机只读共享目录";
  } else {
    title = locale === "en" ? "Remote execution request" : "跨设备受控执行请求";
  }

  const callerName = formatNodeDisplayName(item.caller_org_id, item.caller_principal_id, locale);
  const targetName =
    item.device_label || item.device || (locale === "en" ? "Local runner" : "本机受控环境");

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

function fallbackAuditCopy(
  category: HumanAuditSummary["category"],
  locale: AppLocale,
): { title: string; description: string } {
  if (locale === "en") {
    switch (category) {
      case "approval":
        return {
          title: "Approval activity",
          description: "Recorded a human approval decision or status update.",
        };
      case "control":
        return {
          title: "Node control update",
          description: "Recorded a local node configuration or state change.",
        };
      case "pairing":
        return {
          title: "Device trust activity",
          description: "Recorded a device pairing or trust status change.",
        };
      case "policy":
        return {
          title: "Security policy check",
          description: "Recorded an access or capability policy evaluation.",
        };
    }
  }
  switch (category) {
    case "approval":
      return {
        title: "安全审批记录",
        description: "记录了一次跨设备调用的人工审批状态变化。",
      };
    case "control":
      return {
        title: "节点控制操作",
        description: "记录了一次本机节点配置或运行状态调整。",
      };
    case "pairing":
      return {
        title: "设备信任记录",
        description: "记录了一次可信设备配对或信任关系变更。",
      };
    case "policy":
      return {
        title: "安全策略检查记录",
        description: "记录了一次本地权限与安全边界核验。",
      };
  }
}

export function humanizeAuditRow(row: AuditEventRow, locale: AppLocale): HumanAuditSummary {
  const ev = row.event;
  const name = ev.event_name || "unknown";
  const actor = ev.actor || {};
  const sourceName = formatNodeDisplayName(actor.org_id, actor.principal_id, locale);

  let category: HumanAuditSummary["category"] = "policy";
  if (name.startsWith("approval.")) category = "approval";
  else if (name.startsWith("control.") || name.startsWith("node.") || name.startsWith("job.") || name.startsWith("drop.") || name.startsWith("transfer.")) category = "control";
  else if (name.startsWith("peer.") || name.startsWith("knock.")) category = "pairing";
  else if (name.startsWith("egress.")) category = "policy";

  const copyEntry = AUDIT_EVENT_COPY[name];
  const baseCopy = copyEntry
    ? locale === "en"
      ? copyEntry.en
      : copyEntry.zh
    : fallbackAuditCopy(category, locale);

  let title = baseCopy.title;
  let description = baseCopy.description;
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
      reasonDetail = resolveErrorReason(row.receipt.error_code, locale);
      if (name === "policy.decision_recorded") {
        title = locale === "en" ? "Blocked by access policy check" : "访问安全检查已拦截";
        description =
          locale === "en"
            ? "Access check failed and the request was blocked before reaching local resources."
            : "访问安全检查未通过，系统已在到达本地资源前拦截该请求。";
      }
    }
  } else if (
    name === "node.setup" ||
    name === "cap.grant_issued" ||
    name === "task.completed" ||
    name === "policy.decision_recorded" ||
    name === "policy.allow" ||
    name === "cap.invoke.succeeded" ||
    name.includes("ticket_issued") ||
    name.includes("ticket_consumed") ||
    name.includes("granted") ||
    name.includes("resumed") ||
    name.includes("accepted") ||
    name === "peer.paired" ||
    name.includes("updated")
  ) {
    outcomeLabel =
      name === "policy.decision_recorded" || name === "policy.allow"
        ? locale === "en"
          ? "Allowed"
          : "已放行"
        : locale === "en"
          ? "Completed"
          : "已完成";
    tone = "ok";
  } else if (
    name.includes("denied") ||
    name.includes("deny") ||
    name.includes("rejected") ||
    name.includes("reject") ||
    name.includes("blocked") ||
    name === "knock.block" ||
    name.includes("failed") ||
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
  } else if (name === "peer.pairing.created") {
    outcomeLabel = locale === "en" ? "Completed" : "已生成";
    tone = "ok";
  }

  return { title, description, sourceName, outcomeLabel, reasonDetail, tone, category };
}
