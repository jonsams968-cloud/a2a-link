import type { AppLocale } from "../types/a2a";

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  return /mac|iphone|ipad/i.test(navigator.platform || navigator.userAgent || "");
}

export function commandShortcutLabel(): string {
  return isMacPlatform() ? "⌘K" : "Ctrl K";
}

export interface Messages {
  appSubtitleLive: string;
  appSubtitleDemo: string;
  navGroupPrimary: string;
  navGroupNode: string;
  navApprovals: string;
  navAudit: string;
  navDevices: string;
  navCapabilities: string;
  navSettings: string;
  modeDemo: string;
  modeLive: string;
  simulateRequest: string;
  searchPlaceholder: string;
  statusRunning: string;
  statusReconnecting: string;
  statusPaused: string;
  statusUnauthorized: string;
  statusSample: string;
  killSwitchEngage: string;
  killSwitchResume: string;
  killSwitchBannerTitle: string;
  killSwitchBannerDetail: string;
  themeLight: string;
  themeDark: string;
  langSwitchLabel: string;
  refreshTitle: string;

  // Approvals workspace
  approvalsHeading: string;
  approvalsPendingSuffix: string;
  approvalsEmptyTitle: string;
  approvalsEmptyBody: string;
  approvalsClearExpired: string;
  approvalsRecentHeading: string;
  approvalsViewAllAudit: string;
  colTime: string;
  colStatus: string;
  colRequest: string;
  colSource: string;
  colRemaining: string;
  colEvent: string;
  colDevice: string;
  approvalAllowOnce: string;
  approvalDeny: string;
  approvalSigning: string;
  approvalExpiredNote: string;
  approvalDismissExpired: string;
  approvalDismissNew: string;
  approvalScopeNotice: string;
  approvalShortcutsHint: string;
  fieldCaller: string;
  fieldTarget: string;
  fieldTemplate: string;
  fieldParams: string;
  fieldExpiry: string;
  techPayloadToggle: string;
  selectItemPrompt: string;

  // Audit workspace
  auditHeading: string;
  auditVerified: string;
  auditBroken: string;
  auditTotalUnit: string;
  auditSearchPlaceholder: string;
  auditFilterAll: string;
  auditFilterApproval: string;
  auditFilterPolicy: string;
  auditFilterPairing: string;
  auditFilterControl: string;
  auditReverify: string;
  auditEmpty: string;
  auditFieldSeq: string;
  auditFieldTime: string;
  auditFieldActor: string;
  auditFieldResult: string;
  auditFieldReason: string;
  auditFieldHash: string;
  auditRawEnvelope: string;

  // Devices workspace
  devicesHeading: string;
  devicesPairButton: string;
  devicesEmptyTitle: string;
  devicesEmptyBody: string;
  devicesRevoke: string;
  devicesPendingPairings: string;
  devicesVoidPairing: string;
  devicesAuthorizedCaps: string;
  devicesTechIds: string;
  devicesStateOnline: string;
  devicesStateOffline: string;
  devicesStateTrusted: string;
  pairModalTitle: string;
  pairTabCreate: string;
  pairTabAccept: string;
  pairTtlLabel: string;
  pairGenerateBtn: string;
  pairRegenerateBtn: string;
  pairCopyCode: string;
  pairCopied: string;
  pairValidUntil: string;
  pairInputLabel: string;
  pairInputPlaceholder: string;
  pairAcceptBtn: string;
  pairTrustedSuccess: string;
  pairAckHint: string;
  pairCopyAck: string;
  pairLoopbackOption: string;
  pairClose: string;

  // Capabilities workspace
  capHeading: string;
  capGroupAgents: string;
  capGroupFolders: string;
  capGroupCompute: string;
  capPolicyApproval: string;
  capPolicyReadOnly: string;
  capDefaultTag: string;
  capNoAgents: string;
  capNoFolders: string;
  capNoCompute: string;
  capWorkdirLabel: string;
  capWorkdirPlaceholder: string;
  capApplyChanges: string;
  capResetDraft: string;
  capAddFolderPlaceholder: string;
  capAddFolderBtn: string;
  capRemoveFolder: string;
  capMaxBytesLabel: string;
  capTimeoutLabel: string;
  capWorkerReady: string;
  capWorkerMissing: string;
  capComputeMounted: string;
  capComputeRegistered: string;
  capComputeEmpty: string;
  capParamWhitelist: string;
  capQuotaSummary: string;
  capDraftUnsaved: string;
  capSaving: string;

  // Settings workspace
  settingsHeading: string;
  settingsModeSection: string;
  settingsModeHelp: string;
  settingsProbeBtn: string;
  settingsConnectBtn: string;
  settingsConnecting: string;
  settingsUrlLabel: string;
  settingsTokenLabel: string;
  settingsTokenPlaceholder: string;
  settingsAppearanceSection: string;
  settingsThemeRow: string;
  settingsThemeHint: string;
  settingsLocaleRow: string;
  settingsLocaleHint: string;
  settingsDesktopSection: string;
  settingsTrayRow: string;
  settingsTrayHint: string;
  settingsAutostartRow: string;
  settingsAutostartHint: string;
  settingsDiagnosticsToggle: string;

  // Command palette
  cmdPlaceholder: string;
  cmdEmpty: string;
  cmdNavApprovals: string;
  cmdNavAudit: string;
  cmdNavDevices: string;
  cmdNavCapabilities: string;
  cmdNavSettings: string;
  cmdSimulate: string;
  cmdPairDevice: string;
  cmdProbeNode: string;
  cmdToggleTheme: string;
  cmdToggleLocale: string;

  // Toasts
  toastConnected: string;
  toastProbeFailed: string;
  toastDemoSwitched: string;
  toastApproved: string;
  toastDenied: string;
  toastKillEngaged: string;
  toastKillResumed: string;
  toastSimulated: string;
  toastPeerRevoked: string;
  toastPairingVoided: string;
  toastAgentsSaved: string;
  toastFoldersSaved: string;
  toastAuditReverified: string;
  toastAuditBroken: string;
  toastTokenExpired: string;
  toastClipboardError: string;
}

const ZH: Messages = {
  appSubtitleLive: "本机安全节点",
  appSubtitleDemo: "离线演示数据",
  navGroupPrimary: "日常处理",
  navGroupNode: "节点管理",
  navApprovals: "审批队列",
  navAudit: "安全审计",
  navDevices: "已信设备",
  navCapabilities: "本机能力",
  navSettings: "节点设置",
  modeDemo: "演示",
  modeLive: "本机节点",
  simulateRequest: "模拟请求",
  searchPlaceholder: "搜索或指令",
  statusRunning: "运行正常",
  statusReconnecting: "重连中",
  statusPaused: "已急停",
  statusUnauthorized: "令牌失效",
  statusSample: "演示数据",
  killSwitchEngage: "紧急急停",
  killSwitchResume: "恢复连接",
  killSwitchBannerTitle: "已开启紧急急停，远端调用全部阻断",
  killSwitchBannerDetail: "中继连接已暂停，活跃远端会话已清空。",
  themeLight: "浅色",
  themeDark: "深色",
  langSwitchLabel: "EN",
  refreshTitle: "刷新数据",

  approvalsHeading: "审批队列",
  approvalsPendingSuffix: "项待处理",
  approvalsEmptyTitle: "当前没有待审批请求",
  approvalsEmptyBody: "跨设备调用本机算力或高敏能力时，请求会出现在这里等待单次确认。",
  approvalsClearExpired: "清除超时项",
  approvalsRecentHeading: "最近记录",
  approvalsViewAllAudit: "查看全部审计",
  colTime: "时间",
  colStatus: "状态",
  colRequest: "请求内容",
  colSource: "来源设备",
  colRemaining: "剩余时间",
  colEvent: "事件说明",
  colDevice: "来源",
  approvalAllowOnce: "允许本次执行",
  approvalDeny: "拒绝请求",
  approvalSigning: "正在签名确认…",
  approvalExpiredNote: "该请求已超出确认时限，系统已自动阻断，不会执行任何操作。",
  approvalDismissExpired: "移除记录",
  approvalDismissNew: "再模拟一条",
  approvalScopeNotice: "批准仅对本次参数生效，执行后立即作废。",
  approvalShortcutsHint: "快捷键 Y 允许 · N 拒绝",
  fieldCaller: "来源设备",
  fieldTarget: "执行环境",
  fieldTemplate: "任务模板",
  fieldParams: "调用参数",
  fieldExpiry: "有效状态",
  techPayloadToggle: "原始参数与摘要",
  selectItemPrompt: "在左侧选择一条记录查看详情。",

  auditHeading: "安全审计",
  auditVerified: "签名链完整",
  auditBroken: "签名链异常",
  auditTotalUnit: "条记录",
  auditSearchPlaceholder: "筛选事件、设备或编号",
  auditFilterAll: "全部",
  auditFilterApproval: "审批",
  auditFilterPolicy: "能力",
  auditFilterPairing: "配对",
  auditFilterControl: "控制",
  auditReverify: "重新验签",
  auditEmpty: "没有符合条件的审计记录。",
  auditFieldSeq: "记录序号",
  auditFieldTime: "发生时间",
  auditFieldActor: "操作来源",
  auditFieldResult: "处理结果",
  auditFieldReason: "阻断原因",
  auditFieldHash: "校验摘要",
  auditRawEnvelope: "签名原始记录",

  devicesHeading: "已信设备",
  devicesPairButton: "配对新设备",
  devicesEmptyTitle: "尚未配对其他设备",
  devicesEmptyBody: "点击右上角「配对新设备」生成一次性二维码，完成双端建信。",
  devicesRevoke: "撤销信任",
  devicesPendingPairings: "待确认配对码",
  devicesVoidPairing: "作废",
  devicesAuthorizedCaps: "授权能力",
  devicesTechIds: "设备标识与公钥指纹",
  devicesStateOnline: "在线",
  devicesStateOffline: "离线",
  devicesStateTrusted: "已信任",
  pairModalTitle: "配对新设备",
  pairTabCreate: "生成配对码",
  pairTabAccept: "输入对端码",
  pairTtlLabel: "有效期",
  pairGenerateBtn: "生成一次性配对码",
  pairRegenerateBtn: "重新生成",
  pairCopyCode: "复制配对码",
  pairCopied: "已复制",
  pairValidUntil: "有效至",
  pairInputLabel: "粘贴对端配对码或确认回执",
  pairInputPlaceholder: "在此粘贴一次性配对码…",
  pairAcceptBtn: "导入并建立信任",
  pairTrustedSuccess: "已建立设备信任",
  pairAckHint: "将下方回执码发回发起方以完成双向确认。",
  pairCopyAck: "复制回执码",
  pairLoopbackOption: "本地调试：允许本机回环地址配对",
  pairClose: "关闭",

  capHeading: "本机能力",
  capGroupAgents: "本机 AI 助手",
  capGroupFolders: "只读共享目录",
  capGroupCompute: "受控算力模板",
  capPolicyApproval: "需单次审批",
  capPolicyReadOnly: "仅只读",
  capDefaultTag: "默认",
  capNoAgents: "未检测到已安装的命令行 AI 助手。",
  capNoFolders: "尚未添加只读共享目录。",
  capNoCompute: "尚未注册受控算力模板。",
  capWorkdirLabel: "允许的工作目录",
  capWorkdirPlaceholder: "输入允许访问的工作目录绝对路径",
  capApplyChanges: "保存更改",
  capResetDraft: "还原",
  capAddFolderPlaceholder: "输入要共享的只读目录绝对路径",
  capAddFolderBtn: "添加目录",
  capRemoveFolder: "移除",
  capMaxBytesLabel: "单次输出上限（字节）",
  capTimeoutLabel: "执行超时（毫秒）",
  capWorkerReady: "隔离进程就绪",
  capWorkerMissing: "隔离进程未就绪",
  capComputeMounted: "已挂载",
  capComputeRegistered: "已注册",
  capComputeEmpty: "未配置",
  capParamWhitelist: "参数白名单",
  capQuotaSummary: "资源配额",
  capDraftUnsaved: "有未保存修改",
  capSaving: "正在保存…",

  settingsHeading: "节点设置",
  settingsModeSection: "运行模式与节点连接",
  settingsModeHelp: "仅允许连接本机回环地址（127.0.0.1），控制令牌仅保存在本机内存中。",
  settingsProbeBtn: "自动探测节点",
  settingsConnectBtn: "连接",
  settingsConnecting: "连接中…",
  settingsUrlLabel: "本地控制地址",
  settingsTokenLabel: "控制令牌",
  settingsTokenPlaceholder: "粘贴 control-api.json 中的令牌",
  settingsAppearanceSection: "语言与外观",
  settingsThemeRow: "界面外观",
  settingsThemeHint: "同步切换窗口标题栏与工作区明暗配色",
  settingsLocaleRow: "界面语言",
  settingsLocaleHint: "切换简体中文或英文界面文案",
  settingsDesktopSection: "桌面行为",
  settingsTrayRow: "关闭窗口时最小化到托盘",
  settingsTrayHint: "在后台保持监听，收到新审批请求时弹出系统通知",
  settingsAutostartRow: "开机自动启动",
  settingsAutostartHint: "登录系统后自动驻留托盘",
  settingsDiagnosticsToggle: "节点标识与诊断信息",

  cmdPlaceholder: "输入页面名称或操作指令…",
  cmdEmpty: "没有匹配的指令",
  cmdNavApprovals: "打开审批队列",
  cmdNavAudit: "打开安全审计",
  cmdNavDevices: "打开已信设备",
  cmdNavCapabilities: "打开本机能力",
  cmdNavSettings: "打开节点设置",
  cmdSimulate: "模拟一条新的审批请求",
  cmdPairDevice: "配对新设备",
  cmdProbeNode: "重新探测本机节点",
  cmdToggleTheme: "切换浅色 / 深色外观",
  cmdToggleLocale: "切换界面语言（中文 / English）",

  toastConnected: "已连接本机安全节点",
  toastProbeFailed: "未检测到运行中的本机节点，当前使用演示数据",
  toastDemoSwitched: "已切换至离线演示数据",
  toastApproved: "已签发单次执行许可",
  toastDenied: "已拒绝该请求",
  toastKillEngaged: "已开启紧急急停并断开远端会话",
  toastKillResumed: "已恢复节点连接",
  toastSimulated: "已新增一条模拟审批请求",
  toastPeerRevoked: "已撤销设备信任",
  toastPairingVoided: "已作废配对码",
  toastAgentsSaved: "已保存 AI 助手策略",
  toastFoldersSaved: "已保存只读目录与配额",
  toastAuditReverified: "签名链复核通过",
  toastAuditBroken: "审计签名链校验异常",
  toastTokenExpired: "控制令牌已失效，请重新探测或输入新令牌",
  toastClipboardError: "无法写入剪贴板，请手动选中复制",
};

const EN: Messages = {
  appSubtitleLive: "Local security node",
  appSubtitleDemo: "Offline sample data",
  navGroupPrimary: "Workspace",
  navGroupNode: "Node",
  navApprovals: "Approvals",
  navAudit: "Audit log",
  navDevices: "Trusted devices",
  navCapabilities: "Capabilities",
  navSettings: "Settings",
  modeDemo: "Sample",
  modeLive: "Local node",
  simulateRequest: "Add sample",
  searchPlaceholder: "Search or command",
  statusRunning: "Running",
  statusReconnecting: "Reconnecting",
  statusPaused: "Paused",
  statusUnauthorized: "Token expired",
  statusSample: "Sample data",
  killSwitchEngage: "Pause node",
  killSwitchResume: "Resume node",
  killSwitchBannerTitle: "Node paused. All remote calls are blocked.",
  killSwitchBannerDetail: "Relay connection is suspended and active remote sessions were closed.",
  themeLight: "Light",
  themeDark: "Dark",
  langSwitchLabel: "中文",
  refreshTitle: "Refresh",

  approvalsHeading: "Approvals",
  approvalsPendingSuffix: "pending",
  approvalsEmptyTitle: "No requests waiting",
  approvalsEmptyBody: "Remote compute tasks and guarded actions appear here for single-use confirmation.",
  approvalsClearExpired: "Clear expired",
  approvalsRecentHeading: "Recent activity",
  approvalsViewAllAudit: "Open audit log",
  colTime: "Time",
  colStatus: "State",
  colRequest: "Request",
  colSource: "Device",
  colRemaining: "Expires",
  colEvent: "Event",
  colDevice: "Source",
  approvalAllowOnce: "Allow once",
  approvalDeny: "Deny request",
  approvalSigning: "Signing decision…",
  approvalExpiredNote: "This request timed out and was blocked automatically.",
  approvalDismissExpired: "Remove entry",
  approvalDismissNew: "Add new sample",
  approvalScopeNotice: "Approval applies only to these exact parameters and expires after one run.",
  approvalShortcutsHint: "Press Y to allow, N to deny",
  fieldCaller: "Source device",
  fieldTarget: "Target runner",
  fieldTemplate: "Task template",
  fieldParams: "Parameters",
  fieldExpiry: "Validity",
  techPayloadToggle: "Raw payload & digest",
  selectItemPrompt: "Select an item on the left to inspect its details.",

  auditHeading: "Audit log",
  auditVerified: "Chain verified",
  auditBroken: "Verification failed",
  auditTotalUnit: "entries",
  auditSearchPlaceholder: "Filter events, devices, or IDs",
  auditFilterAll: "All",
  auditFilterApproval: "Approvals",
  auditFilterPolicy: "Capabilities",
  auditFilterPairing: "Pairing",
  auditFilterControl: "Controls",
  auditReverify: "Verify chain",
  auditEmpty: "No audit entries match the current filter.",
  auditFieldSeq: "Sequence",
  auditFieldTime: "Timestamp",
  auditFieldActor: "Source",
  auditFieldResult: "Outcome",
  auditFieldReason: "Block reason",
  auditFieldHash: "Event digest",
  auditRawEnvelope: "Signed record",

  devicesHeading: "Trusted devices",
  devicesPairButton: "Pair device",
  devicesEmptyTitle: "No paired devices yet",
  devicesEmptyBody: "Generate a one-time pairing code to establish signed trust with another machine.",
  devicesRevoke: "Revoke trust",
  devicesPendingPairings: "Pending pairing codes",
  devicesVoidPairing: "Revoke",
  devicesAuthorizedCaps: "Shared scope",
  devicesTechIds: "Identity & key fingerprint",
  devicesStateOnline: "Online",
  devicesStateOffline: "Offline",
  devicesStateTrusted: "Trusted",
  pairModalTitle: "Pair new device",
  pairTabCreate: "Create code",
  pairTabAccept: "Enter code",
  pairTtlLabel: "Expires in",
  pairGenerateBtn: "Generate one-time code",
  pairRegenerateBtn: "Regenerate",
  pairCopyCode: "Copy code",
  pairCopied: "Copied",
  pairValidUntil: "Valid until",
  pairInputLabel: "Paste the peer pairing code or acknowledgement code",
  pairInputPlaceholder: "Paste pairing code…",
  pairAcceptBtn: "Import and trust",
  pairTrustedSuccess: "Device added to trusted list",
  pairAckHint: "Send this acknowledgement code back to complete mutual pairing.",
  pairCopyAck: "Copy ack code",
  pairLoopbackOption: "Local testing: allow loopback relay address",
  pairClose: "Close",

  capHeading: "Capabilities",
  capGroupAgents: "Local AI agents",
  capGroupFolders: "Read-only folders",
  capGroupCompute: "Compute templates",
  capPolicyApproval: "Requires approval",
  capPolicyReadOnly: "Read-only",
  capDefaultTag: "Default",
  capNoAgents: "No local CLI agents detected.",
  capNoFolders: "No read-only folders shared yet.",
  capNoCompute: "No compute templates registered.",
  capWorkdirLabel: "Allowed working directory",
  capWorkdirPlaceholder: "Absolute path to working directory",
  capApplyChanges: "Save changes",
  capResetDraft: "Reset",
  capAddFolderPlaceholder: "Absolute path to share read-only",
  capAddFolderBtn: "Add folder",
  capRemoveFolder: "Remove",
  capMaxBytesLabel: "Max output (bytes)",
  capTimeoutLabel: "Timeout (ms)",
  capWorkerReady: "Worker ready",
  capWorkerMissing: "Worker unavailable",
  capComputeMounted: "Mounted",
  capComputeRegistered: "Registered",
  capComputeEmpty: "Unconfigured",
  capParamWhitelist: "Allowed parameters",
  capQuotaSummary: "Resource limits",
  capDraftUnsaved: "Unsaved changes",
  capSaving: "Saving…",

  settingsHeading: "Settings",
  settingsModeSection: "Connection & mode",
  settingsModeHelp: "Connections are restricted to loopback addresses (127.0.0.1). Tokens stay in memory.",
  settingsProbeBtn: "Detect local node",
  settingsConnectBtn: "Connect",
  settingsConnecting: "Connecting…",
  settingsUrlLabel: "Control URL",
  settingsTokenLabel: "Control token",
  settingsTokenPlaceholder: "Paste bearer token from control-api.json",
  settingsAppearanceSection: "Language & appearance",
  settingsThemeRow: "Theme",
  settingsThemeHint: "Updates both the workspace palette and native window frame",
  settingsLocaleRow: "Interface language",
  settingsLocaleHint: "Switch between Simplified Chinese and English",
  settingsDesktopSection: "Desktop behavior",
  settingsTrayRow: "Minimize to tray on close",
  settingsTrayHint: "Stay in the background and show native alerts for new requests",
  settingsAutostartRow: "Launch at login",
  settingsAutostartHint: "Start minimized to the system tray when you sign in",
  settingsDiagnosticsToggle: "Node identity & diagnostics",

  cmdPlaceholder: "Jump to a view or run an action…",
  cmdEmpty: "No matching commands",
  cmdNavApprovals: "Open Approvals",
  cmdNavAudit: "Open Audit log",
  cmdNavDevices: "Open Trusted devices",
  cmdNavCapabilities: "Open Capabilities",
  cmdNavSettings: "Open Settings",
  cmdSimulate: "Add a sample approval request",
  cmdPairDevice: "Pair a new device",
  cmdProbeNode: "Detect local node",
  cmdToggleTheme: "Toggle light / dark theme",
  cmdToggleLocale: "Switch language (中文 / English)",

  toastConnected: "Connected to local node",
  toastProbeFailed: "No running local node found; showing sample data",
  toastDemoSwitched: "Switched to offline sample data",
  toastApproved: "Single-use approval issued",
  toastDenied: "Request denied",
  toastKillEngaged: "Node paused and remote sessions closed",
  toastKillResumed: "Node connection resumed",
  toastSimulated: "Sample approval request added",
  toastPeerRevoked: "Device trust revoked",
  toastPairingVoided: "Pairing code revoked",
  toastAgentsSaved: "Agent access policy saved",
  toastFoldersSaved: "Read-only folders and limits saved",
  toastAuditReverified: "Audit chain verified",
  toastAuditBroken: "Audit chain verification failed",
  toastTokenExpired: "Control token expired; detect again or enter a new token",
  toastClipboardError: "Clipboard unavailable; copy manually",
};

export function getMessages(locale: AppLocale): Messages {
  return locale === "en" ? EN : ZH;
}
