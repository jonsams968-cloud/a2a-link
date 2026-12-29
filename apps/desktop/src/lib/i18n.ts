import type { AppLocale } from "../types/a2a";

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  return /mac|iphone|ipad/i.test(navigator.platform || navigator.userAgent || "");
}

export function commandShortcutLabel(): string {
  return isMacPlatform() ? "⌘K" : "Ctrl K";
}

export interface Messages {
  sidebarRelayLocal: string;
  sidebarRelayCross: string;
  sidebarRelayPaused: string;
  sidebarRelayOffline: string;
  sidebarRelayClickHint: string;
  navGroupPrimary: string;
  navGroupNode: string;
  navApprovals: string;
  navAudit: string;
  navDevices: string;
  navCapabilities: string;
  navSettings: string;
  searchPlaceholder: string;
  statusRunning: string;
  statusReconnecting: string;
  statusPaused: string;
  statusUnauthorized: string;
  statusOffline: string;
  killSwitchEngage: string;
  killSwitchResume: string;
  killSwitchBannerTitle: string;
  killSwitchBannerDetail: string;
  themeLight: string;
  themeDark: string;
  langSwitchLabel: string;
  refreshTitle: string;

  // Browser preview / disconnected state
  previewTitle: string;
  previewBody: string;
  previewRetryBtn: string;
  previewManualToggle: string;

  // Approvals workspace
  approvalsHeading: string;
  approvalsPendingSuffix: string;
  approvalsEmptyTitle: string;
  approvalsEmptyBody: string;
  approvalsProtectionActive: string;
  approvalsTelemetryPeers: string;
  approvalsTelemetryCaps: string;
  approvalsTelemetryAudit: string;
  approvalsTelemetryAuditBroken: string;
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
  approvalScopeNotice: string;
  approvalShortcutsHint: string;
  fieldCaller: string;
  fieldTarget: string;
  fieldParams: string;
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
  auditFieldTime: string;
  auditFieldActor: string;
  auditFieldResult: string;
  auditFieldReason: string;
  auditTechDetailsToggle: string;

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
  capAgentReady: string;
  capAgentUnverified: string;
  capAgentMissing: string;
  capAgentUnavailable: string;
  capAgentUnavailableHint: string;
  capFoldersMultiHint: string;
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
  settingsManagedSection: string;
  settingsManagedRunning: string;
  settingsManagedExternal: string;
  settingsManagedExternalHint: string;
  settingsManagedStopped: string;
  settingsStopNodeBtn: string;
  settingsCurrentRelayLabel: string;
  settingsRestartPassphraseLabel: string;
  settingsRestartPassphrasePlaceholder: string;
  settingsRestartApplyBtn: string;
  settingsUnlockStartBtn: string;
  settingsRestarting: string;
  settingsMcpSection: string;
  settingsMcpHelp: string;
  settingsMcpPathLabel: string;
  settingsMcpCopyBtn: string;
  settingsMcpCopied: string;
  settingsMcpShowConfig: string;
  settingsMcpHideConfig: string;
  settingsAdvancedConnToggle: string;

  // Tooltips
  tooltipKillEngage: string;
  tooltipKillResume: string;
  tooltipSearch: string;
  tooltipAuditVerified: string;
  tooltipAuditBroken: string;
  tooltipFolderAlias: string;
  tooltipSidebarCollapse: string;
  tooltipSidebarExpand: string;

  // Relay 2-choice selector
  relayModeLocalTitle: string;
  relayModeLocalDesc: string;
  relayModeCrossTitle: string;
  relayModeCrossDesc: string;
  relayModeActiveBadge: string;
  relayModeRecommendedBadge: string;
  relayAdvancedToggle: string;
  relayLoopbackAllow: string;

  // Onboarding & Unlock
  onboardStep1Tag: string;
  onboardStep2Tag: string;
  onboardTitleSetup: string;
  onboardSubtitleSetup: string;
  onboardOrgLabel: string;
  onboardPrincipalLabel: string;
  onboardPassphraseLabel: string;
  onboardPassphrasePlaceholder: string;
  onboardPassphraseConfirmLabel: string;
  onboardPassphraseConfirmPlaceholder: string;
  onboardPassphraseHint: string;
  onboardNextBtn: string;
  onboardBackBtn: string;
  onboardRelayLabel: string;
  onboardRelayPlaceholder: string;
  onboardStartBtn: string;
  onboardStarting: string;
  onboardUnlockTitle: string;
  onboardUnlockSubtitle: string;
  onboardUnlockNodeLabel: string;
  onboardUnlockModeLabel: string;
  onboardUnlockSwitchRelay: string;
  onboardUnlockHideRelay: string;
  onboardUnlockBtn: string;
  onboardUnlocking: string;
  onboardManualToggle: string;
  onboardErrPassphraseShort: string;
  onboardErrPassphraseMismatch: string;
  onboardErrPassphraseEmpty: string;
  onboardErrInvalidId: string;
  onboardErrRelayRequired: string;
  onboardErrSidecarMissing: string;

  // Command palette
  cmdPlaceholder: string;
  cmdEmpty: string;
  cmdNavApprovals: string;
  cmdNavAudit: string;
  cmdNavDevices: string;
  cmdNavCapabilities: string;
  cmdNavSettings: string;
  cmdPairDevice: string;
  cmdProbeNode: string;
  cmdToggleTheme: string;
  cmdToggleLocale: string;

  // Toasts
  toastConnected: string;
  toastProbeFailed: string;
  toastNodeStopped: string;
  toastRelaySwitched: string;
  toastApproved: string;
  toastDenied: string;
  toastKillEngaged: string;
  toastKillResumed: string;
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
  sidebarRelayLocal: "本机中继",
  sidebarRelayCross: "跨设备中继",
  sidebarRelayPaused: "节点已暂停",
  sidebarRelayOffline: "节点未连接",
  sidebarRelayClickHint: "点击前往节点设置切换中继",
  navGroupPrimary: "日常处理",
  navGroupNode: "节点管理",
  navApprovals: "审批队列",
  navAudit: "安全审计",
  navDevices: "已信设备",
  navCapabilities: "本机能力",
  navSettings: "节点设置",
  searchPlaceholder: "搜索或指令",
  statusRunning: "运行正常",
  statusReconnecting: "重连中",
  statusPaused: "已暂停",
  statusUnauthorized: "令牌失效",
  statusOffline: "未连接",
  killSwitchEngage: "暂停节点",
  killSwitchResume: "恢复连接",
  killSwitchBannerTitle: "节点已暂停，远端调用已全部阻断",
  killSwitchBannerDetail: "中继连接已暂停，活跃远端会话已清空。",
  themeLight: "浅色",
  themeDark: "深色",
  langSwitchLabel: "EN",
  refreshTitle: "刷新数据",

  previewTitle: "请在桌面端启动或手动连接控制面",
  previewBody: "当前未接入运行中的本机安全节点。请在 A2A-Link 桌面端中初始化或解锁节点，或输入本地控制地址与令牌手动接入。",
  previewRetryBtn: "探测本机节点",
  previewManualToggle: "手动连接外部控制面",

  approvalsHeading: "审批队列",
  approvalsPendingSuffix: "项待处理",
  approvalsEmptyTitle: "当前没有待确认请求",
  approvalsEmptyBody: "节点保护已开启。当远端设备请求调用本机 AI 助手或受控算力时，会在这里等待你的单次确认。",
  approvalsProtectionActive: "节点保护已开启",
  approvalsTelemetryPeers: "已信任设备",
  approvalsTelemetryCaps: "已开启能力",
  approvalsTelemetryAudit: "已校验审计",
  approvalsTelemetryAuditBroken: "审计链异常",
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
  approvalScopeNotice: "批准仅对本次参数生效，执行后立即作废。",
  approvalShortcutsHint: "快捷键 Y 允许 · N 拒绝",
  fieldCaller: "来源设备",
  fieldTarget: "执行环境",
  fieldParams: "涉及资源与参数",
  techPayloadToggle: "查看技术详情（开发者）",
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
  auditFieldTime: "发生时间",
  auditFieldActor: "来源主体",
  auditFieldResult: "执行结果",
  auditFieldReason: "拦截原因",
  auditTechDetailsToggle: "查看技术详情（开发者）",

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
  capAgentReady: "已就绪",
  capAgentUnverified: "已安装（未验证）",
  capAgentMissing: "未安装",
  capAgentUnavailable: "暂不可用",
  capAgentUnavailableHint: "当前包装脚本或运行环境暂不兼容，无法开启开关",
  capFoldersMultiHint: "已共享多个目录时，远端将按目录名称隔离访问，无法跨目录读取。",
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
  settingsModeSection: "控制面连接与探测",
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
  settingsManagedSection: "托管节点与中继控制",
  settingsManagedRunning: "当前由桌面端后台托管运行中",
  settingsManagedExternal: "已接入外部运行的本机节点（不会干预其进程）",
  settingsManagedExternalHint: "如需由桌面端托管启动或切换中继，请先停止当前外部运行的 a2a-node 进程。",
  settingsManagedStopped: "本机节点未在后台运行",
  settingsStopNodeBtn: "停止托管节点",
  settingsCurrentRelayLabel: "当前中继地址",
  settingsRestartPassphraseLabel: "输入密钥口令以应用并重启",
  settingsRestartPassphrasePlaceholder: "输入本机密钥口令（仅内存传递，不落盘）",
  settingsRestartApplyBtn: "应用并重启节点",
  settingsUnlockStartBtn: "解锁并启动节点",
  settingsRestarting: "正在启动节点…",
  settingsMcpSection: "宿主 AI 工具接入（a2a-mcp）",
  settingsMcpHelp: "复制下方 JSON 片段至 Claude Code、Codex、Cursor 或 Antigravity 的 MCP 配置中，并替换为你的本机口令即可直连。",
  settingsMcpPathLabel: "内置 a2a-mcp 路径",
  settingsMcpCopyBtn: "一键复制 MCP 配置",
  settingsMcpCopied: "已复制配置",
  settingsMcpShowConfig: "查看配置 JSON",
  settingsMcpHideConfig: "收起配置 JSON",
  settingsAdvancedConnToggle: "高级连接设置（开发者）",

  tooltipKillEngage: "立即阻断所有远端调用，本地密钥与配置保留，随时可恢复",
  tooltipKillResume: "恢复中继连接并重新允许受信任设备发起调用",
  tooltipSearch: "打开命令面板快速跳转页面或执行常用操作",
  tooltipAuditVerified: "每条记录经 SHA-256 链式签名，篡改可即时检出",
  tooltipAuditBroken: "检测到审计签名链校验异常，请排查日志完整性",
  tooltipFolderAlias: "远端仅可通过该目录别名隔离访问，无法跨目录读取",
  tooltipSidebarCollapse: "收起侧栏",
  tooltipSidebarExpand: "展开侧栏",

  relayModeLocalTitle: "本机快速中继",
  relayModeLocalDesc: "自动使用内嵌本地中继（ws://127.0.0.1:9000，默认自动启用回环），无需手动填写地址。",
  relayModeCrossTitle: "跨设备公网中继",
  relayModeCrossDesc: "连接 wss:// 加密中继服务器，支持多台设备跨网络配对与远程协同。",
  relayModeActiveBadge: "当前使用中",
  relayModeRecommendedBadge: "推荐",
  relayAdvancedToggle: "高级选项（本地调试）",
  relayLoopbackAllow: "本地调试允许 ws:// 回环地址",

  onboardStep1Tag: "步骤 1 / 2 · 本机身份与密钥口令",
  onboardStep2Tag: "步骤 2 / 2 · 选择启动模式",
  onboardTitleSetup: "欢迎使用 A2A-Link",
  onboardSubtitleSetup: "无需终端配置，两步完成加密节点初始化并连接安全网络。",
  onboardOrgLabel: "设备 / 组织标识（Org ID）",
  onboardPrincipalLabel: "负责人标识（Principal）",
  onboardPassphraseLabel: "设置本机密钥口令",
  onboardPassphrasePlaceholder: "至少 8 位字符，用于加密本地私钥",
  onboardPassphraseConfirmLabel: "确认密钥口令",
  onboardPassphraseConfirmPlaceholder: "再次输入密钥口令",
  onboardPassphraseHint: "安全红线：口令仅在内存中清零传递至节点进程，绝不写入任何配置文件、日志或前端存储。",
  onboardNextBtn: "下一步：选择启动模式",
  onboardBackBtn: "返回上一步",
  onboardRelayLabel: "中继服务器地址",
  onboardRelayPlaceholder: "wss://relay.example.com",
  onboardStartBtn: "初始化并启动节点",
  onboardStarting: "正在初始化并启动节点…",
  onboardUnlockTitle: "解锁并启动本机节点",
  onboardUnlockSubtitle: "检测到本机已完成密钥初始化，输入口令即可后台拉起托管节点。",
  onboardUnlockNodeLabel: "本机节点",
  onboardUnlockModeLabel: "中继模式",
  onboardUnlockSwitchRelay: "切换中继模式",
  onboardUnlockHideRelay: "收起中继切换",
  onboardUnlockBtn: "解锁并启动本机节点",
  onboardUnlocking: "正在解锁并启动…",
  onboardManualToggle: "手动连接外部控制面",
  onboardErrPassphraseShort: "密钥口令长度至少需要 8 位字符",
  onboardErrPassphraseMismatch: "两次输入的密钥口令不一致",
  onboardErrPassphraseEmpty: "请输入本机密钥口令",
  onboardErrInvalidId: "标识格式无效：请使用 1-64 位字母、数字、点、下划线或连字符（不能包含 ..）",
  onboardErrRelayRequired: "请填写有效的 wss:// 中继服务器地址",
  onboardErrSidecarMissing: "未检测到内置节点 Sidecar 组件，请确认安装包完整或通过下方手动连接外部控制面",

  cmdPlaceholder: "输入页面名称或操作指令…",
  cmdEmpty: "没有匹配的指令",
  cmdNavApprovals: "打开审批队列",
  cmdNavAudit: "打开安全审计",
  cmdNavDevices: "打开已信设备",
  cmdNavCapabilities: "打开本机能力",
  cmdNavSettings: "打开节点设置",
  cmdPairDevice: "配对新设备",
  cmdProbeNode: "重新探测本机节点",
  cmdToggleTheme: "切换浅色 / 深色外观",
  cmdToggleLocale: "切换界面语言（中文 / English）",

  toastConnected: "已连接本机安全节点",
  toastProbeFailed: "未检测到运行中的本机节点",
  toastNodeStopped: "已停止托管节点",
  toastRelaySwitched: "已应用新中继配置并重启节点",
  toastApproved: "已签发单次执行许可",
  toastDenied: "已拒绝该请求",
  toastKillEngaged: "已暂停节点并断开远端会话",
  toastKillResumed: "已恢复节点连接",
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
  sidebarRelayLocal: "Local relay",
  sidebarRelayCross: "Cross-device relay",
  sidebarRelayPaused: "Node paused",
  sidebarRelayOffline: "Node offline",
  sidebarRelayClickHint: "Click to configure relay in Settings",
  navGroupPrimary: "Workspace",
  navGroupNode: "Node",
  navApprovals: "Approvals",
  navAudit: "Audit log",
  navDevices: "Trusted devices",
  navCapabilities: "Capabilities",
  navSettings: "Settings",
  searchPlaceholder: "Search or command",
  statusRunning: "Running",
  statusReconnecting: "Reconnecting",
  statusPaused: "Paused",
  statusUnauthorized: "Token expired",
  statusOffline: "Offline",
  killSwitchEngage: "Pause node",
  killSwitchResume: "Resume node",
  killSwitchBannerTitle: "Node paused. All remote calls are blocked.",
  killSwitchBannerDetail: "Relay connection is suspended and active remote sessions were closed.",
  themeLight: "Light",
  themeDark: "Dark",
  langSwitchLabel: "中文",
  refreshTitle: "Refresh",

  previewTitle: "Launch in desktop app or connect manually",
  previewBody: "No running local node is attached. Start or unlock the managed node in the A2A-Link desktop app, or connect manually to an external local control plane.",
  previewRetryBtn: "Detect local node",
  previewManualToggle: "Connect manually to external control plane",

  approvalsHeading: "Approvals",
  approvalsPendingSuffix: "pending",
  approvalsEmptyTitle: "No requests waiting",
  approvalsEmptyBody: "Node protection is active. Remote requests to run local AI agents or guarded compute tasks will appear here for single-use confirmation.",
  approvalsProtectionActive: "Node protection active",
  approvalsTelemetryPeers: "trusted devices",
  approvalsTelemetryCaps: "enabled capabilities",
  approvalsTelemetryAudit: "verified audit entries",
  approvalsTelemetryAuditBroken: "audit chain alert",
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
  approvalScopeNotice: "Approval applies only to these exact parameters and expires after one run.",
  approvalShortcutsHint: "Press Y to allow, N to deny",
  fieldCaller: "Source device",
  fieldTarget: "Target runner",
  fieldParams: "Resources & parameters",
  techPayloadToggle: "Technical details (developer)",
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
  auditFieldTime: "Timestamp",
  auditFieldActor: "Source",
  auditFieldResult: "Outcome",
  auditFieldReason: "Block reason",
  auditTechDetailsToggle: "Technical details (developer)",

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
  capAgentReady: "Ready",
  capAgentUnverified: "Installed (unverified)",
  capAgentMissing: "Not installed",
  capAgentUnavailable: "Unavailable",
  capAgentUnavailableHint: "Wrapper script or runtime is not compatible yet",
  capFoldersMultiHint: "When multiple folders are shared, remote callers access each folder by name in an isolated sandbox.",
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
  settingsModeSection: "Control plane connection",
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
  settingsManagedSection: "Managed node & relay",
  settingsManagedRunning: "Managed in background by this desktop instance",
  settingsManagedExternal: "Connected to an externally launched local node",
  settingsManagedExternalHint: "Stop the external a2a-node process first if you want the desktop app to manage or switch relays.",
  settingsManagedStopped: "Local node is not running",
  settingsStopNodeBtn: "Stop managed node",
  settingsCurrentRelayLabel: "Active relay URL",
  settingsRestartPassphraseLabel: "Keystore passphrase to start / apply",
  settingsRestartPassphrasePlaceholder: "Enter local passphrase (memory-only, never stored)",
  settingsRestartApplyBtn: "Apply & restart node",
  settingsUnlockStartBtn: "Unlock & start node",
  settingsRestarting: "Starting node…",
  settingsMcpSection: "Host AI tool integration (a2a-mcp)",
  settingsMcpHelp: "Copy this JSON snippet into Claude Code, Codex, Cursor, or Antigravity MCP settings and fill in your local passphrase.",
  settingsMcpPathLabel: "Bundled a2a-mcp path",
  settingsMcpCopyBtn: "Copy MCP config",
  settingsMcpCopied: "Copied",
  settingsMcpShowConfig: "Show config JSON",
  settingsMcpHideConfig: "Hide config JSON",
  settingsAdvancedConnToggle: "Advanced connection settings (developer)",

  tooltipKillEngage: "Immediately blocks all remote calls. Local keys and settings stay intact and can be resumed anytime.",
  tooltipKillResume: "Resume relay connection and allow trusted devices to connect again.",
  tooltipSearch: "Open command palette to jump to a view or run actions.",
  tooltipAuditVerified: "Each entry is SHA-256 hash-chained; any tampering is detected immediately.",
  tooltipAuditBroken: "Audit hash chain verification failed; inspect log integrity.",
  tooltipFolderAlias: "Remote callers access this folder via its isolated alias without cross-folder traversal.",
  tooltipSidebarCollapse: "Collapse sidebar",
  tooltipSidebarExpand: "Expand sidebar",

  relayModeLocalTitle: "Local Quickstart Relay",
  relayModeLocalDesc: "Automatically uses the bundled local relay (ws://127.0.0.1:9000 with loopback enabled)—no manual URL needed.",
  relayModeCrossTitle: "Cross-Device Public Relay",
  relayModeCrossDesc: "Connect via an encrypted wss:// relay server for cross-device pairing and remote collaboration.",
  relayModeActiveBadge: "Active",
  relayModeRecommendedBadge: "Recommended",
  relayAdvancedToggle: "Advanced (local debug)",
  relayLoopbackAllow: "Allow ws:// loopback for local testing",

  onboardStep1Tag: "Step 1 of 2 · Identity & passphrase",
  onboardStep2Tag: "Step 2 of 2 · Launch mode",
  onboardTitleSetup: "Welcome to A2A-Link",
  onboardSubtitleSetup: "Zero-terminal setup: initialize your encrypted local node in two steps.",
  onboardOrgLabel: "Device / Organization ID",
  onboardPrincipalLabel: "Principal ID",
  onboardPassphraseLabel: "Create local keystore passphrase",
  onboardPassphrasePlaceholder: "At least 8 characters to encrypt local keys",
  onboardPassphraseConfirmLabel: "Confirm passphrase",
  onboardPassphraseConfirmPlaceholder: "Re-enter passphrase",
  onboardPassphraseHint: "Security guarantee: passphrases are held only in zeroized memory and passed via environment variable—never written to disk, logs, or frontend storage.",
  onboardNextBtn: "Next: choose launch mode",
  onboardBackBtn: "Back",
  onboardRelayLabel: "Relay server URL",
  onboardRelayPlaceholder: "wss://relay.example.com",
  onboardStartBtn: "Initialize & start node",
  onboardStarting: "Initializing & starting node…",
  onboardUnlockTitle: "Unlock & start local node",
  onboardUnlockSubtitle: "An encrypted keystore already exists on this machine. Enter your passphrase to launch the background node.",
  onboardUnlockNodeLabel: "Local node",
  onboardUnlockModeLabel: "Relay mode",
  onboardUnlockSwitchRelay: "Switch relay mode",
  onboardUnlockHideRelay: "Hide relay options",
  onboardUnlockBtn: "Unlock & start node",
  onboardUnlocking: "Unlocking & starting…",
  onboardManualToggle: "Connect manually to external control plane",
  onboardErrPassphraseShort: "Passphrase must be at least 8 characters",
  onboardErrPassphraseMismatch: "Passphrases do not match",
  onboardErrPassphraseEmpty: "Please enter your keystore passphrase",
  onboardErrInvalidId: "Invalid ID format: use 1-64 chars of [A-Za-z0-9._-] without ..",
  onboardErrRelayRequired: "Please enter a valid wss:// relay URL",
  onboardErrSidecarMissing: "Bundled sidecar binaries were not found in this installation directory",

  cmdPlaceholder: "Jump to a view or run an action…",
  cmdEmpty: "No matching commands",
  cmdNavApprovals: "Open Approvals",
  cmdNavAudit: "Open Audit log",
  cmdNavDevices: "Open Trusted devices",
  cmdNavCapabilities: "Open Capabilities",
  cmdNavSettings: "Open Settings",
  cmdPairDevice: "Pair a new device",
  cmdProbeNode: "Detect local node",
  cmdToggleTheme: "Toggle light / dark theme",
  cmdToggleLocale: "Switch language (中文 / English)",

  toastConnected: "Connected to local node",
  toastProbeFailed: "No running local node detected",
  toastNodeStopped: "Managed node stopped",
  toastRelaySwitched: "Relay settings applied and node restarted",
  toastApproved: "Single-use approval issued",
  toastDenied: "Request denied",
  toastKillEngaged: "Node paused and remote sessions closed",
  toastKillResumed: "Node connection resumed",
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
