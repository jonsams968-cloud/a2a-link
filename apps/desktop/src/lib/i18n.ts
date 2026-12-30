import type { AppLocale } from "../types/a2a";

export function isMacPlatform(): boolean {
  if (typeof navigator === "undefined") return false;
  return /mac|iphone|ipad/i.test(navigator.platform || navigator.userAgent || "");
}

export function commandShortcutLabel(): string {
  return isMacPlatform() ? "⌘K" : "Ctrl K";
}

export interface Messages {
  // Top floating navigation
  navAriaLabel: string;
  navOverview: string;
  navAccess: string;
  navAudit: string;
  statusOnline: string;
  statusReconnecting: string;
  statusPaused: string;
  statusUnauthorized: string;
  statusOffline: string;
  relayLabelLocal: string;
  relayLabelCross: string;
  killSwitchEngage: string;
  killSwitchResume: string;
  themeLight: string;
  themeDark: string;
  langSwitchLabel: string;
  refreshTitle: string;
  settingsTitle: string;
  sheetClose: string;

  // Browser preview / disconnected state
  previewTitle: string;
  previewBody: string;
  previewRetryBtn: string;
  previewManualToggle: string;

  // Overview workspace (scalable topology + approval morph + Bento cockpit)
  overviewHeading: string;
  topoTrustedDevicesUnit: string;
  topoTrustedDeviceSingular: string;
  topoPairQuickBtn: string;
  topoRemoteEmpty: string;
  topoEmptyHint: string;
  topoClusterMoreSuffix: string;
  topoClusterExpand: string;
  topoClusterCollapse: string;
  topoNodeCapsUnit: string;
  topoNodeNoCaps: string;
  topoFleetSearchPlaceholder: string;
  topoFleetFilterAll: string;
  topoFleetFilterOnline: string;
  topoFleetEmpty: string;
  topoChannelLocal: string;
  topoChannelCross: string;
  topoChannelPaused: string;
  topoLocalCapsPrefix: string;
  topoLocalCapsSuffix: string;
  topoPausedNotice: string;
  approvalFocusTitle: string;
  approvalWaitingLabel: string;
  approvalTimedOutLabel: string;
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
  overviewRecentEmpty: string;
  overviewQuickCapsEmpty: string;
  overviewFoldersSummary: string;
  overviewNoFoldersShort: string;

  // Modular overview card deck
  deckSectionTitle: string;
  deckCustomizeBtn: string;
  deckDoneBtn: string;
  deckResetBtn: string;
  deckLibraryHint: string;
  deckEditControlsLabel: string;
  deckMovePrev: string;
  deckMoveNext: string;
  deckToggleSpan: string;
  deckSpanCompact: string;
  deckSpanWide: string;
  deckHideCard: string;
  deckEmptyState: string;
  cardAgentsTitle: string;
  cardAgentsDesc: string;
  cardAgentsAction: string;
  cardPulseTitle: string;
  cardPulseDesc: string;
  cardPulseAction: string;
  cardPulseAllowedLabel: string;
  cardPulseBlockedLabel: string;
  cardPulseControlLabel: string;
  cardBoundaryTitle: string;
  cardBoundaryDesc: string;
  cardBoundaryAction: string;
  cardBoundaryComputeTitle: string;
  cardPeersTitle: string;
  cardPeersDesc: string;
  cardPeersPairShort: string;
  cardKnockTitle: string;
  cardKnockDesc: string;
  cardKnockEmpty: string;
  cardKnockReject: string;
  cardKnockBlock: string;
  cardKnockAllowOnce: string;
  cardKnockPromoteFriend: string;
  cardTransfersTitle: string;
  cardTransfersDesc: string;
  cardTransfersEmpty: string;
  cardTransfersCancel: string;
  cardTelemetryTitle: string;
  cardTelemetryDesc: string;
  cardTelemetryChainLabel: string;
  cardTelemetryRelayLabel: string;
  cardTelemetrySessionsLabel: string;

  // Audit workspace & detail sheet
  auditHeading: string;
  auditDetailTitle: string;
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
  auditTraceFilterPrefix: string;
  auditTraceClear: string;
  auditViewTraceBtn: string;

  // Access workspace (Trusted devices + Local capabilities)
  accessHeading: string;
  accessDevicesTitle: string;
  accessDevicesSubtitle: string;
  circleAll: string;
  circleSelfDevice: string;
  circleFriend: string;
  circleGuest: string;
  devicesPairButton: string;
  devicesInviteFriendBtn: string;
  devicesDoorbellBtn: string;
  doorbellEnabledLabel: string;
  doorbellPublicCardTitle: string;
  doorbellRelayHintLabel: string;
  doorbellBlockedTitle: string;
  doorbellUnblockBtn: string;
  doorbellSaveBtn: string;
  peerAclTitle: string;
  peerAclCircleLabel: string;
  peerAclRemarkLabel: string;
  peerAclSurfacesLabel: string;
  peerAclIdsLabel: string;
  peerAclApprovalLabel: string;
  peerAclApprovalAlwaysAsk: string;
  peerAclApprovalAutoReadOnly: string;
  peerAclApprovalBoundedBudget: string;
  peerAclExpiresLabel: string;
  peerAclSaveBtn: string;
  surfaceKindData: string;
  surfaceKindControlledAgent: string;
  surfaceKindTransfer: string;
  surfaceKindStorageDrop: string;
  surfaceKindCompute: string;
  pairCircleLabel: string;
  pairFriendLabelPlaceholder: string;
  capGroupControlledAgents: string;
  capControlledProxyBadge: string;
  capControlledNoProfiles: string;
  capControlledProfileIdPlaceholder: string;
  capControlledWorkdirPlaceholder: string;
  capControlledIsoDirPlaceholder: string;
  capControlledDomainsPlaceholder: string;
  capControlledRequireApproval: string;
  capControlledAddProfileBtn: string;
  capGroupTransfer: string;
  capTransferEnableLabel: string;
  capTransferMaxBytesLabel: string;
  capTransferConcurrencyLabel: string;
  capTransferTimeoutLabel: string;
  capGroupStorageDrop: string;
  capDropEnableLabel: string;
  capDropRootLabel: string;
  capDropTotalBytesLabel: string;
  capDropSlotBytesLabel: string;
  capDropTtlLabel: string;
  toastPeerPolicySaved: string;
  toastKnockDecided: string;
  toastDoorbellSaved: string;
  toastControlledAgentsSaved: string;
  toastTransferSaved: string;
  toastStorageDropSaved: string;
  toastJobCancelled: string;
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
  deviceDetailTitle: string;
  deviceFieldId: string;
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
  pairGlobeLabel: string;
  pairShortCodeLabel: string;
  pairSaveImageBtn: string;
  pairCopyImageBtn: string;
  pairCopyShortCodeBtn: string;
  pairImageCopied: string;
  pairImageSaved: string;
  pairWaitingPeer: string;
  pairStatusExpired: string;
  pairOfflineFallbackNotice: string;
  pairSasLabel: string;
  pairConfirmTrustBtn: string;
  pairResponderDoneHint: string;
  pairBidirectionalDone: string;
  pairShortInputLabel: string;
  pairShortInputPlaceholder: string;
  pairLookupBtn: string;
  pairDropzoneHint: string;
  pairChooseImageBtn: string;
  pairImageInvalid: string;
  pairAdvancedRawToggle: string;
  pairImageExportError: string;

  accessCapsTitle: string;
  accessCapsSubtitle: string;
  capGroupAgents: string;
  capGroupFolders: string;
  capGroupCompute: string;
  capPolicyApproval: string;
  capPolicyReadOnly: string;
  capDefaultTag: string;
  capAgentUnavailable: string;
  capAgentMissing: string;
  capAgentUnavailableHint: string;
  capAgentModeSafe: string;
  capAgentModeAutoTools: string;
  capAgentModeGroupLabel: string;
  capFoldersMultiHint: string;
  capNoAgents: string;
  capNoFolders: string;
  capNoCompute: string;
  capWorkdirLabel: string;
  capWorkdirPlaceholder: string;
  capDefaultAgentLabel: string;
  capApplyChanges: string;
  capResetDraft: string;
  capAddFolderPlaceholder: string;
  capAddFolderBtn: string;
  capRemoveFolder: string;
  capQuotaAdvancedToggle: string;
  capMaxBytesLabel: string;
  capTimeoutLabel: string;
  capWorkerReady: string;
  capWorkerMissing: string;
  capComputeMounted: string;
  capComputeRegistered: string;
  capComputeEmpty: string;
  capComputeDetailTitle: string;
  capComputeStatusLabel: string;
  capParamWhitelist: string;
  capQuotaSummary: string;
  capDraftUnsaved: string;
  capSaving: string;

  // Settings drawer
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
  settingsLocaleRow: string;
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
  settingsMcpFormatLabel: string;
  settingsMcpFormatJson: string;
  settingsMcpFormatToml: string;
  settingsMcpPathLabel: string;
  settingsMcpCopyBtn: string;
  settingsMcpCopyTomlBtn: string;
  settingsMcpCopied: string;
  settingsAdvancedConnToggle: string;

  // Tooltips
  tooltipKillEngage: string;
  tooltipKillResume: string;
  tooltipSearch: string;
  tooltipSettings: string;
  tooltipAuditVerified: string;
  tooltipAuditBroken: string;
  tooltipFolderAlias: string;
  tooltipAgentExecMode: string;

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
  cmdDialogLabel: string;
  cmdPlaceholder: string;
  cmdEmpty: string;
  cmdNavOverview: string;
  cmdNavAccess: string;
  cmdNavAudit: string;
  cmdOpenSettings: string;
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
  navAriaLabel: "主导航",
  navOverview: "总览",
  navAccess: "权限",
  navAudit: "审计",
  statusOnline: "在线",
  statusReconnecting: "重连中",
  statusPaused: "已暂停",
  statusUnauthorized: "令牌失效",
  statusOffline: "离线",
  relayLabelLocal: "本机中继",
  relayLabelCross: "跨设备中继",
  killSwitchEngage: "暂停",
  killSwitchResume: "恢复",
  themeLight: "浅色",
  themeDark: "深色",
  langSwitchLabel: "EN",
  refreshTitle: "刷新数据",
  settingsTitle: "节点设置",
  sheetClose: "关闭抽屉",

  previewTitle: "请在桌面端启动或手动连接控制面",
  previewBody:
    "当前未接入运行中的本机安全节点。请在 A2A-Link 桌面端中初始化或解锁节点，或输入本地控制地址与令牌手动接入。",
  previewRetryBtn: "探测本机节点",
  previewManualToggle: "手动连接外部控制面",

  overviewHeading: "总览",
  topoTrustedDevicesUnit: "台信任设备",
  topoTrustedDeviceSingular: "台信任设备",
  topoPairQuickBtn: "配对设备",
  topoRemoteEmpty: "尚未配对设备",
  topoEmptyHint: "点击立即配对",
  topoClusterMoreSuffix: "台其他设备",
  topoClusterExpand: "展开全部",
  topoClusterCollapse: "收起阵列",
  topoNodeCapsUnit: "项授权",
  topoNodeNoCaps: "已建信",
  topoFleetSearchPlaceholder: "搜索设备名称或标识…",
  topoFleetFilterAll: "全部",
  topoFleetFilterOnline: "在线",
  topoFleetEmpty: "没有匹配的信任设备",
  topoChannelLocal: "本机直连通道",
  topoChannelCross: "加密中继通道",
  topoChannelPaused: "通道已暂停",
  topoLocalCapsPrefix: "已开放",
  topoLocalCapsSuffix: "项能力",
  topoPausedNotice: "节点已暂停，所有远端调用已阻断",
  approvalFocusTitle: "待确认请求",
  approvalWaitingLabel: "等待单次确认",
  approvalTimedOutLabel: "已超时自动阻断",
  approvalAllowOnce: "允许本次",
  approvalDeny: "拒绝",
  approvalSigning: "正在签名确认…",
  approvalExpiredNote: "该请求已超出确认时限，系统已自动阻断，不会执行任何操作。",
  approvalDismissExpired: "移除记录",
  approvalScopeNotice: "批准仅对本次参数生效，执行后立即作废。",
  approvalShortcutsHint: "Y 允许 · N 拒绝",
  fieldCaller: "来源设备",
  fieldTarget: "执行环境",
  fieldParams: "目标与参数",
  techPayloadToggle: "查看技术载荷（开发者）",
  overviewRecentEmpty: "暂无安全审计动态，节点正安静护航中。",
  overviewQuickCapsEmpty: "尚未检测到本地 AI 助手。",
  overviewFoldersSummary: "只读共享目录",
  overviewNoFoldersShort: "未共享目录",

  deckSectionTitle: "空间卡片",
  deckCustomizeBtn: "自定义卡片",
  deckDoneBtn: "完成",
  deckResetBtn: "恢复默认",
  deckLibraryHint: "勾选要在首页呈现的卡片；支持拖动卡片或点击箭头调整顺序与尺寸。",
  deckEditControlsLabel: "卡片编排",
  deckMovePrev: "前移",
  deckMoveNext: "后移",
  deckToggleSpan: "切换尺寸",
  deckSpanCompact: "半宽",
  deckSpanWide: "全宽",
  deckHideCard: "隐藏卡片",
  deckEmptyState: "当前已隐藏全部卡片，可点击上方「自定义卡片」勾选添加，或一键恢复默认布局。",
  cardAgentsTitle: "本地 AI 助手控制板",
  cardAgentsDesc: "触感磁贴开关，即时热重载控制已开放的本地 AI 助手",
  cardAgentsAction: "管理权限",
  cardPulseTitle: "实时安全脉搏",
  cardPulseDesc: "状态占比微条与最近 5 条白话安全动态时间轴",
  cardPulseAction: "全部审计",
  cardPulseAllowedLabel: "允许",
  cardPulseBlockedLabel: "拦截",
  cardPulseControlLabel: "控制",
  cardBoundaryTitle: "共享边界与受控算力",
  cardBoundaryDesc: "只读共享目录芯片坞与受控计算模板暴露面总览",
  cardBoundaryAction: "配置边界",
  cardBoundaryComputeTitle: "受控算力模板",
  cardPeersTitle: "信任设备群像",
  cardPeersDesc: "紧凑设备徽章格，悬停联动点亮顶部贝塞尔拓扑连线",
  cardPeersPairShort: "配对",
  cardKnockTitle: "门铃 · 访客敲门",
  cardKnockDesc: "陌生访客通过公开名片敲门时浮现，支持四选一快速处置",
  cardKnockEmpty: "当前没有待处理的陌生敲门请求。",
  cardKnockReject: "拒绝",
  cardKnockBlock: "拉黑",
  cardKnockAllowOnce: "仅允许本次",
  cardKnockPromoteFriend: "设为朋友",
  cardTransfersTitle: "跨节点任务进度",
  cardTransfersDesc: "实时追踪异步拉取与加密盲投递进度、速率与哈希核验",
  cardTransfersEmpty: "当前没有运行中的跨节点任务。",
  cardTransfersCancel: "取消",
  cardTelemetryTitle: "防篡改链与节点仪表",
  cardTelemetryDesc: "加密审计链校验状态、中继通道模式与急停恢复控制",
  cardTelemetryChainLabel: "防篡改审计链",
  cardTelemetryRelayLabel: "中继通道",
  cardTelemetrySessionsLabel: "活跃会话",

  auditHeading: "安全审计",
  auditDetailTitle: "审计详单",
  auditVerified: "防篡改哈希链已校验",
  auditBroken: "审计哈希链异常",
  auditTotalUnit: "条事件",
  auditSearchPlaceholder: "搜索事件、设备或编号",
  auditFilterAll: "全部",
  auditFilterApproval: "审批",
  auditFilterPolicy: "策略",
  auditFilterPairing: "配对",
  auditFilterControl: "控制",
  auditReverify: "重新校验",
  auditEmpty: "没有符合条件的审计记录。",
  auditFieldTime: "发生时间",
  auditFieldActor: "来源设备",
  auditFieldResult: "执行结果",
  auditFieldReason: "阻断原因",
  auditTechDetailsToggle: "查看开发者原始字段",
  auditTraceFilterPrefix: "多跳链路过滤",
  auditTraceClear: "清除链路过滤",
  auditViewTraceBtn: "按 trace_id 查看整条多跳链路",

  accessHeading: "权限",
  accessDevicesTitle: "三圈连接与门铃",
  accessDevicesSubtitle: "按「我的设备 / 朋友 / 访客」三圈分层管理连接与细粒度权限，随时开关对外公开名片与门铃。",
  circleAll: "全部",
  circleSelfDevice: "我的设备",
  circleFriend: "朋友",
  circleGuest: "访客",
  devicesPairButton: "配对我的设备",
  devicesInviteFriendBtn: "邀请朋友",
  devicesDoorbellBtn: "公开名片与门铃",
  doorbellEnabledLabel: "开启对外陌生人门铃（关闭时直接拒收全部敲门）",
  doorbellPublicCardTitle: "对外公开名片（仅含公开面摘要）",
  doorbellRelayHintLabel: "公开中继路由标识",
  doorbellBlockedTitle: "已拉黑访客公钥",
  doorbellUnblockBtn: "解除拉黑",
  doorbellSaveBtn: "保存门铃设置",
  peerAclTitle: "实时权限策略（Per-Peer ACL）",
  peerAclCircleLabel: "信任圈层",
  peerAclRemarkLabel: "备注名",
  peerAclSurfacesLabel: "允许访问的面",
  peerAclIdsLabel: "允许资源 ID 白名单（逗号分隔，留空默认拒绝）",
  peerAclApprovalLabel: "审批模式",
  peerAclApprovalAlwaysAsk: "每次请求弹窗确认",
  peerAclApprovalAutoReadOnly: "仅只读免批",
  peerAclApprovalBoundedBudget: "限定额度自动放行",
  peerAclExpiresLabel: "有效期截止（RFC3339，可选）",
  peerAclSaveBtn: "应用权限策略",
  surfaceKindData: "只读数据面",
  surfaceKindControlledAgent: "通用受控操控面",
  surfaceKindTransfer: "高速传输面",
  surfaceKindStorageDrop: "本地存储中转面",
  surfaceKindCompute: "受控计算面",
  pairCircleLabel: "邀请圈层",
  pairFriendLabelPlaceholder: "朋友备注（如：老王）",
  capGroupControlledAgents: "通用受控操控面",
  capControlledProxyBadge: "内置本地出站代理已拦截局域网与非白名单出站",
  capControlledNoProfiles: "尚未配置隔离操控 Profile。",
  capControlledProfileIdPlaceholder: "Profile ID（如 web-reader）",
  capControlledWorkdirPlaceholder: "隔离工作目录绝对路径",
  capControlledIsoDirPlaceholder: "专用隔离浏览器 Profile 目录（禁止系统主配置）",
  capControlledDomainsPlaceholder: "允许域名白名单（逗号分隔，如 example.com, *.docs.rs）",
  capControlledRequireApproval: "高敏调用需单次人工审批",
  capControlledAddProfileBtn: "保存操控 Profile",
  capGroupTransfer: "高速传输面",
  capTransferEnableLabel: "启用 Rust 原生高速拉取与流式 AEAD 加密直投引擎",
  capTransferMaxBytesLabel: "单任务体积上限（字节）",
  capTransferConcurrencyLabel: "最大并发任务数",
  capTransferTimeoutLabel: "传输超时（毫秒）",
  capGroupStorageDrop: "本地存储中转面",
  capDropEnableLabel: "启用本地隔离中转目录与一次性加密盲投递槽",
  capDropRootLabel: "隔离中转根目录（绝对路径）",
  capDropTotalBytesLabel: "总空间上限（字节）",
  capDropSlotBytesLabel: "单槽体积上限（字节）",
  capDropTtlLabel: "默认自动过期时间（秒）",
  toastPeerPolicySaved: "已热更新对端权限策略",
  toastKnockDecided: "已处置访客敲门请求",
  toastDoorbellSaved: "已保存对外名片与门铃设置",
  toastControlledAgentsSaved: "已保存通用受控操控面与出站代理白名单",
  toastTransferSaved: "已保存高速传输面配额",
  toastStorageDropSaved: "已保存本地存储中转面配置",
  toastJobCancelled: "已取消跨节点任务",
  devicesEmptyTitle: "尚未配对其他设备",
  devicesEmptyBody: "点击「配对新设备」生成一次性二维码或粘贴对端码，完成双端加密建信。",
  devicesRevoke: "撤销信任",
  devicesPendingPairings: "待生效配对邀请",
  devicesVoidPairing: "作废",
  devicesAuthorizedCaps: "授权能力",
  devicesTechIds: "技术指纹与标识",
  devicesStateOnline: "在线",
  devicesStateOffline: "离线",
  devicesStateTrusted: "已信任",
  deviceDetailTitle: "设备详单",
  deviceFieldId: "设备标识",
  pairModalTitle: "配对新设备",
  pairTabCreate: "发起配对",
  pairTabAccept: "接受配对",
  pairTtlLabel: "有效期",
  pairGenerateBtn: "生成 6 位配对码",
  pairRegenerateBtn: "重新生成",
  pairCopyCode: "复制原始码",
  pairCopied: "已复制",
  pairValidUntil: "有效至",
  pairInputLabel: "粘贴原始配对码或回执码（兼容旧版）",
  pairInputPlaceholder: "在此粘贴 a2a-pair-v1.… 或 a2a-pair-ack-v1.…",
  pairAcceptBtn: "导入并建立信任",
  pairTrustedSuccess: "已建立设备信任",
  pairAckHint: "将下方回执码发回发起方以完成双向确认。",
  pairCopyAck: "复制回执码",
  pairLoopbackOption: "本地调试：允许本机回环地址配对",
  pairClose: "关闭",
  pairGlobeLabel: "设备粒子地球信任卡",
  pairShortCodeLabel: "6 位一步配对短码",
  pairSaveImageBtn: "保存图片",
  pairCopyImageBtn: "复制图片",
  pairCopyShortCodeBtn: "复制短码",
  pairImageCopied: "已复制图片",
  pairImageSaved: "已保存图片",
  pairWaitingPeer: "等待对方输入 6 位短码或拖入配对图…",
  pairStatusExpired: "当前配对码已过期，请重新生成新的 6 位配对码。",
  pairOfflineFallbackNotice: "当前中继未开启一步信箱，已自动切换为离线粒子地球配对图。",
  pairSasLabel: "双方校验短指纹（请核对一致）",
  pairConfirmTrustBtn: "确认信任",
  pairResponderDoneHint: "已信任发起方，等待对方在屏幕上点一次「确认信任」即完成双向建信。",
  pairBidirectionalDone: "双向加密建信已完成",
  pairShortInputLabel: "输入对方 6 位数字短码",
  pairShortInputPlaceholder: "例如 482 · 917",
  pairLookupBtn: "识别对端",
  pairDropzoneHint: "拖入粒子地球 PNG 配对图、Ctrl+V 粘贴图片，或选择文件",
  pairChooseImageBtn: "选择图片",
  pairImageInvalid: "未在图片中识别到有效配对载荷，请直接输入图片上的 6 位数字短码。",
  pairAdvancedRawToggle: "高级：手动粘贴 / 复制原始配对码",
  pairImageExportError: "导出配对图失败，请使用 6 位短码或高级配对码。",

  accessCapsTitle: "本机能力边界",
  accessCapsSubtitle: "精细控制远端可调用的 AI 助手、只读共享文件夹与受控计算模板，保存即热重载生效。",
  capGroupAgents: "本地 AI 助手",
  capGroupFolders: "只读共享文件夹",
  capGroupCompute: "受控计算模板",
  capPolicyApproval: "需单次审批",
  capPolicyReadOnly: "仅只读",
  capDefaultTag: "默认",
  capAgentUnavailable: "暂不可用",
  capAgentMissing: "未安装",
  capAgentUnavailableHint: "当前包装脚本或运行环境暂不兼容，无法开启开关",
  capAgentModeSafe: "纯对话",
  capAgentModeAutoTools: "允许执行",
  capAgentModeGroupLabel: "工具执行权限",
  capFoldersMultiHint: "已共享多个目录时，远端将按目录别名隔离访问，无法跨目录读取。",
  capNoAgents: "未检测到已安装的命令行 AI 助手。",
  capNoFolders: "尚未添加只读共享文件夹。",
  capNoCompute: "尚未注册受控计算模板。",
  capWorkdirLabel: "允许的工作目录",
  capWorkdirPlaceholder: "输入允许访问的工作目录绝对路径",
  capDefaultAgentLabel: "默认 AI 助手",
  capApplyChanges: "保存更改",
  capResetDraft: "重置",
  capAddFolderPlaceholder: "输入要共享的只读文件夹绝对路径",
  capAddFolderBtn: "添加目录",
  capRemoveFolder: "移除",
  capQuotaAdvancedToggle: "配额与超时高级设置",
  capMaxBytesLabel: "单次输出上限（字节）",
  capTimeoutLabel: "执行超时（毫秒）",
  capWorkerReady: "隔离进程就绪",
  capWorkerMissing: "隔离进程未就绪",
  capComputeMounted: "已挂载",
  capComputeRegistered: "已注册",
  capComputeEmpty: "未配置",
  capComputeDetailTitle: "计算模板详单",
  capComputeStatusLabel: "运行状态",
  capParamWhitelist: "参数白名单 Schema",
  capQuotaSummary: "资源配额",
  capDraftUnsaved: "有未保存更改",
  capSaving: "正在保存…",

  settingsHeading: "节点设置",
  settingsModeSection: "手动连接控制面",
  settingsModeHelp: "仅允许连接本机回环地址（127.0.0.1），控制令牌仅保存在本机内存中。",
  settingsProbeBtn: "探测节点",
  settingsConnectBtn: "连接",
  settingsConnecting: "连接中…",
  settingsUrlLabel: "本地控制地址",
  settingsTokenLabel: "控制令牌",
  settingsTokenPlaceholder: "粘贴 control-api.json 中的令牌",
  settingsAppearanceSection: "外观与语言",
  settingsThemeRow: "界面外观",
  settingsLocaleRow: "界面语言",
  settingsDesktopSection: "桌面行为",
  settingsTrayRow: "关闭窗口时最小化到托盘",
  settingsTrayHint: "在后台保持监听，收到新审批请求时弹出系统通知",
  settingsAutostartRow: "开机自动启动",
  settingsAutostartHint: "登录系统后自动驻留托盘",
  settingsDiagnosticsToggle: "节点标识与诊断信息",
  settingsManagedSection: "节点启停与中继切换",
  settingsManagedRunning: "当前由桌面端后台托管运行中",
  settingsManagedExternal: "已接入外部运行的本机节点（不会干预其进程）",
  settingsManagedExternalHint: "如需由桌面端托管启动或切换中继，请先停止当前外部运行的 a2a-node 进程。",
  settingsManagedStopped: "本机节点未在后台运行",
  settingsStopNodeBtn: "停止托管节点",
  settingsCurrentRelayLabel: "当前中继",
  settingsRestartPassphraseLabel: "输入密钥口令以应用并重启",
  settingsRestartPassphrasePlaceholder: "输入本机密钥口令（仅内存传递，不落盘）",
  settingsRestartApplyBtn: "应用并重启节点",
  settingsUnlockStartBtn: "解锁并启动节点",
  settingsRestarting: "正在启动节点…",
  settingsMcpSection: "宿主 AI 工具接入（a2a-mcp）",
  settingsMcpHelp: "默认动态跟随当前桌面端中继，无需切换中继后重改配置；选择 JSON 或 Codex TOML 后一键复制并填入本机口令。",
  settingsMcpFormatLabel: "MCP 配置格式",
  settingsMcpFormatJson: "JSON",
  settingsMcpFormatToml: "Codex TOML",
  settingsMcpPathLabel: "内置 a2a-mcp 路径",
  settingsMcpCopyBtn: "复制 JSON 配置",
  settingsMcpCopyTomlBtn: "复制 Codex TOML",
  settingsMcpCopied: "已复制配置",
  settingsAdvancedConnToggle: "手动控制面连接（开发者）",

  tooltipKillEngage: "立即暂停节点并断开所有远端会话；本地密钥与配置保留，随时可恢复",
  tooltipKillResume: "恢复中继连接并重新允许信任设备发起调用",
  tooltipSearch: "打开快捷命令面板",
  tooltipSettings: "打开节点设置抽屉",
  tooltipAuditVerified: "每条审计事件均经 SHA-256 哈希链防篡改签名校验，任何修改都会立即检出",
  tooltipAuditBroken: "检测到审计哈希链校验异常，请排查本地日志完整性",
  tooltipFolderAlias: "远端仅能通过此目录别名在独立沙箱中只读访问，无法跨目录越权",
  tooltipAgentExecMode: "开启后允许自有设备（self_device）通过此助手在本机执行命令与工具；朋友与访客圈始终限制为安全模式。",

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

  cmdDialogLabel: "快捷命令面板",
  cmdPlaceholder: "输入视图名称或操作指令…",
  cmdEmpty: "没有匹配的指令",
  cmdNavOverview: "前往总览",
  cmdNavAccess: "前往权限（设备与能力）",
  cmdNavAudit: "前往安全审计",
  cmdOpenSettings: "打开节点设置抽屉",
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
  toastPairingVoided: "已作废配对邀请",
  toastAgentsSaved: "已保存 AI 助手策略",
  toastFoldersSaved: "已保存只读目录与配额",
  toastAuditReverified: "审计哈希链校验通过",
  toastAuditBroken: "审计哈希链校验异常",
  toastTokenExpired: "控制令牌已失效，请重新探测或输入新令牌",
  toastClipboardError: "无法写入剪贴板，请手动选中复制",
};

const EN: Messages = {
  navAriaLabel: "Primary navigation",
  navOverview: "Overview",
  navAccess: "Access",
  navAudit: "Audit",
  statusOnline: "Online",
  statusReconnecting: "Reconnecting",
  statusPaused: "Paused",
  statusUnauthorized: "Token expired",
  statusOffline: "Offline",
  relayLabelLocal: "Local relay",
  relayLabelCross: "Cross-device relay",
  killSwitchEngage: "Pause",
  killSwitchResume: "Resume",
  themeLight: "Light",
  themeDark: "Dark",
  langSwitchLabel: "中文",
  refreshTitle: "Refresh",
  settingsTitle: "Node settings",
  sheetClose: "Close panel",

  previewTitle: "Launch in desktop app or connect manually",
  previewBody:
    "No running local node is attached. Start or unlock the managed node in the A2A-Link desktop app, or connect manually to an external local control plane.",
  previewRetryBtn: "Detect local node",
  previewManualToggle: "Connect manually to external control plane",

  overviewHeading: "Overview",
  topoTrustedDevicesUnit: "trusted devices",
  topoTrustedDeviceSingular: "trusted device",
  topoPairQuickBtn: "Pair device",
  topoRemoteEmpty: "No paired devices",
  topoEmptyHint: "Click to pair",
  topoClusterMoreSuffix: "more devices",
  topoClusterExpand: "Show all",
  topoClusterCollapse: "Collapse",
  topoNodeCapsUnit: "caps",
  topoNodeNoCaps: "Trusted",
  topoFleetSearchPlaceholder: "Search device name or ID…",
  topoFleetFilterAll: "All",
  topoFleetFilterOnline: "Online",
  topoFleetEmpty: "No matching trusted devices",
  topoChannelLocal: "Local direct channel",
  topoChannelCross: "Encrypted relay",
  topoChannelPaused: "Channel paused",
  topoLocalCapsPrefix: "",
  topoLocalCapsSuffix: "capabilities enabled",
  topoPausedNotice: "Node is paused; all remote calls are blocked.",
  approvalFocusTitle: "Pending approval",
  approvalWaitingLabel: "Waiting for confirmation",
  approvalTimedOutLabel: "Blocked · timed out",
  approvalAllowOnce: "Allow once",
  approvalDeny: "Deny",
  approvalSigning: "Signing decision…",
  approvalExpiredNote: "This request timed out and was blocked automatically.",
  approvalDismissExpired: "Remove entry",
  approvalScopeNotice: "Approval applies only to these exact parameters and expires after one run.",
  approvalShortcutsHint: "Y allow · N deny",
  fieldCaller: "Source device",
  fieldTarget: "Target runner",
  fieldParams: "Target & parameters",
  techPayloadToggle: "Technical payload (developer)",
  overviewRecentEmpty: "No audit events yet. Your local node is guarding quietly.",
  overviewQuickCapsEmpty: "No local AI agents detected yet.",
  overviewFoldersSummary: "Read-only folders",
  overviewNoFoldersShort: "No folders shared",

  deckSectionTitle: "Workspace cards",
  deckCustomizeBtn: "Customize cards",
  deckDoneBtn: "Done",
  deckResetBtn: "Reset layout",
  deckLibraryHint: "Toggle cards on Overview; drag cards or use arrows to reorder and resize.",
  deckEditControlsLabel: "Card controls",
  deckMovePrev: "Move earlier",
  deckMoveNext: "Move later",
  deckToggleSpan: "Toggle size",
  deckSpanCompact: "Half",
  deckSpanWide: "Full",
  deckHideCard: "Hide card",
  deckEmptyState: "All cards are currently hidden. Click Customize cards above or restore the default layout.",
  cardAgentsTitle: "Local AI agents",
  cardAgentsDesc: "Tactile tiles with instant hot-reload switches for local CLI agents",
  cardAgentsAction: "Manage access",
  cardPulseTitle: "Live security pulse",
  cardPulseDesc: "Outcome ratio bar and recent 5 plain-language audit events",
  cardPulseAction: "All audit",
  cardPulseAllowedLabel: "Allowed",
  cardPulseBlockedLabel: "Blocked",
  cardPulseControlLabel: "Control",
  cardBoundaryTitle: "Shared boundaries & compute",
  cardBoundaryDesc: "Read-only folder chip dock and registered compute job templates",
  cardBoundaryAction: "Configure",
  cardBoundaryComputeTitle: "Compute templates",
  cardPeersTitle: "Trusted devices",
  cardPeersDesc: "Compact peer badges linked live to the topology stage above",
  cardPeersPairShort: "Pair",
  cardKnockTitle: "Doorbell · Visitor knocks",
  cardKnockDesc: "Appears when strangers knock via your public card with 4-way disposition",
  cardKnockEmpty: "No pending visitor knocks.",
  cardKnockReject: "Reject",
  cardKnockBlock: "Block key",
  cardKnockAllowOnce: "Allow once",
  cardKnockPromoteFriend: "Promote to Friend",
  cardTransfersTitle: "Cross-node jobs & transfers",
  cardTransfersDesc: "Live async transfer progress, throughput, hash verification, and cancel",
  cardTransfersEmpty: "No active cross-node jobs.",
  cardTransfersCancel: "Cancel",
  cardTelemetryTitle: "Audit chain & node telemetry",
  cardTelemetryDesc: "Tamper-evident chain status, relay channel, and pause control",
  cardTelemetryChainLabel: "Audit hash chain",
  cardTelemetryRelayLabel: "Relay channel",
  cardTelemetrySessionsLabel: "Active sessions",

  auditHeading: "Audit log",
  auditDetailTitle: "Audit detail",
  auditVerified: "Tamper-evident chain verified",
  auditBroken: "Audit chain alert",
  auditTotalUnit: "events",
  auditSearchPlaceholder: "Search events, devices, or IDs",
  auditFilterAll: "All",
  auditFilterApproval: "Approvals",
  auditFilterPolicy: "Policy",
  auditFilterPairing: "Pairing",
  auditFilterControl: "Control",
  auditReverify: "Verify chain",
  auditEmpty: "No audit entries match the current filter.",
  auditFieldTime: "Timestamp",
  auditFieldActor: "Source device",
  auditFieldResult: "Outcome",
  auditFieldReason: "Block reason",
  auditTechDetailsToggle: "Developer raw fields",
  auditTraceFilterPrefix: "Trace filter",
  auditTraceClear: "Clear trace filter",
  auditViewTraceBtn: "Filter full multi-hop trace",

  accessHeading: "Access",
  accessDevicesTitle: "Three-circle peers & doorbell",
  accessDevicesSubtitle: "Manage Self Devices, Friends, and Guests with live per-peer ACLs and stranger doorbell controls.",
  circleAll: "All",
  circleSelfDevice: "My devices",
  circleFriend: "Friends",
  circleGuest: "Guests",
  devicesPairButton: "Pair my device",
  devicesInviteFriendBtn: "Invite friend",
  devicesDoorbellBtn: "Public card & doorbell",
  doorbellEnabledLabel: "Enable stranger doorbell (fail-closed when off)",
  doorbellPublicCardTitle: "Public Agent Card (public surfaces only)",
  doorbellRelayHintLabel: "Public relay route hint",
  doorbellBlockedTitle: "Blocked visitor keys",
  doorbellUnblockBtn: "Unblock",
  doorbellSaveBtn: "Save doorbell settings",
  peerAclTitle: "Live Per-Peer ACL",
  peerAclCircleLabel: "Trust circle",
  peerAclRemarkLabel: "Label",
  peerAclSurfacesLabel: "Allowed surface kinds",
  peerAclIdsLabel: "Allowed surface IDs (comma-separated; empty denies all)",
  peerAclApprovalLabel: "Approval mode",
  peerAclApprovalAlwaysAsk: "Always ask",
  peerAclApprovalAutoReadOnly: "Auto read-only",
  peerAclApprovalBoundedBudget: "Bounded budget",
  peerAclExpiresLabel: "Expires at (RFC3339, optional)",
  peerAclSaveBtn: "Apply ACL policy",
  surfaceKindData: "Read-only data",
  surfaceKindControlledAgent: "Controlled agent",
  surfaceKindTransfer: "High-speed transfer",
  surfaceKindStorageDrop: "Local storage drop",
  surfaceKindCompute: "Controlled compute",
  pairCircleLabel: "Invite circle",
  pairFriendLabelPlaceholder: "Friend label (e.g. Alex)",
  capGroupControlledAgents: "Controlled agent surface",
  capControlledProxyBadge: "Local egress proxy blocks LAN & non-allowlisted domains",
  capControlledNoProfiles: "No isolated controlled agent profiles configured.",
  capControlledProfileIdPlaceholder: "Profile ID (e.g. web-reader)",
  capControlledWorkdirPlaceholder: "Isolated workspace absolute path",
  capControlledIsoDirPlaceholder: "Dedicated browser profile dir (default browser paths rejected)",
  capControlledDomainsPlaceholder: "Allowed domains (comma-separated, e.g. example.com, *.docs.rs)",
  capControlledRequireApproval: "Require single-use approval for sensitive runs",
  capControlledAddProfileBtn: "Save controlled profile",
  capGroupTransfer: "High-speed transfer surface",
  capTransferEnableLabel: "Enable native Rust HTTP/HTTPS pull & streaming AEAD sealed push",
  capTransferMaxBytesLabel: "Max job size (bytes)",
  capTransferConcurrencyLabel: "Max concurrent jobs",
  capTransferTimeoutLabel: "Transfer timeout (ms)",
  capGroupStorageDrop: "Local storage drop surface",
  capDropEnableLabel: "Enable isolated local drop directory & one-time sealed slots",
  capDropRootLabel: "Isolated drop root directory (absolute path)",
  capDropTotalBytesLabel: "Total quota (bytes)",
  capDropSlotBytesLabel: "Max slot size (bytes)",
  capDropTtlLabel: "Default TTL (seconds)",
  toastPeerPolicySaved: "Updated peer ACL policy live",
  toastKnockDecided: "Resolved visitor knock request",
  toastDoorbellSaved: "Saved public card & doorbell settings",
  toastControlledAgentsSaved: "Saved controlled agent profile & egress allowlist",
  toastTransferSaved: "Saved high-speed transfer settings",
  toastStorageDropSaved: "Saved local storage drop settings",
  toastJobCancelled: "Cancelled cross-node job",
  devicesEmptyTitle: "No paired devices yet",
  devicesEmptyBody: "Generate a one-time pairing code or paste a peer code to establish signed trust.",
  devicesRevoke: "Revoke trust",
  devicesPendingPairings: "Pending pairing invitations",
  devicesVoidPairing: "Revoke",
  devicesAuthorizedCaps: "Authorized scope",
  devicesTechIds: "Identity & key fingerprint",
  devicesStateOnline: "Online",
  devicesStateOffline: "Offline",
  devicesStateTrusted: "Trusted",
  deviceDetailTitle: "Device detail",
  deviceFieldId: "Device ID",
  pairModalTitle: "Pair new device",
  pairTabCreate: "Initiate",
  pairTabAccept: "Accept",
  pairTtlLabel: "Expires in",
  pairGenerateBtn: "Generate 6-digit code",
  pairRegenerateBtn: "Regenerate",
  pairCopyCode: "Copy raw code",
  pairCopied: "Copied",
  pairValidUntil: "Valid until",
  pairInputLabel: "Paste raw pairing code or ack code (legacy)",
  pairInputPlaceholder: "Paste a2a-pair-v1.… or a2a-pair-ack-v1.…",
  pairAcceptBtn: "Import and trust",
  pairTrustedSuccess: "Device added to trusted list",
  pairAckHint: "Send this acknowledgement code back to complete mutual pairing.",
  pairCopyAck: "Copy ack code",
  pairLoopbackOption: "Local testing: allow loopback relay address",
  pairClose: "Close",
  pairGlobeLabel: "Device particle globe trust card",
  pairShortCodeLabel: "6-digit one-step code",
  pairSaveImageBtn: "Save image",
  pairCopyImageBtn: "Copy image",
  pairCopyShortCodeBtn: "Copy code",
  pairImageCopied: "Image copied",
  pairImageSaved: "Image saved",
  pairWaitingPeer: "Waiting for peer to enter the 6-digit code or drop the PNG card…",
  pairStatusExpired: "This pairing code has expired. Generate a new 6-digit code to try again.",
  pairOfflineFallbackNotice: "Relay mailbox unavailable; switched to offline particle globe PNG card.",
  pairSasLabel: "Shared verification code (verify both sides match)",
  pairConfirmTrustBtn: "Confirm trust",
  pairResponderDoneHint: "Initiator trusted. Ask them to click Confirm trust once to finish mutual pairing.",
  pairBidirectionalDone: "Mutual encrypted trust established",
  pairShortInputLabel: "Enter peer 6-digit short code",
  pairShortInputPlaceholder: "e.g. 482 · 917",
  pairLookupBtn: "Find device",
  pairDropzoneHint: "Drop a Particle Globe PNG card, press Ctrl+V to paste an image, or select a file",
  pairChooseImageBtn: "Choose PNG",
  pairImageInvalid: "No valid A2A-Link pairing payload found in this PNG. Enter the 6-digit code printed on the card.",
  pairAdvancedRawToggle: "Advanced: paste or copy raw pairing text",
  pairImageExportError: "Could not export PNG card. Use the 6-digit code or raw code instead.",

  accessCapsTitle: "Local capability boundaries",
  accessCapsSubtitle: "Choose which local AI agents, read-only folders, and compute templates are exposed. Changes hot-reload immediately.",
  capGroupAgents: "Local AI agents",
  capGroupFolders: "Read-only folders",
  capGroupCompute: "Compute templates",
  capPolicyApproval: "Requires approval",
  capPolicyReadOnly: "Read-only",
  capDefaultTag: "Default",
  capAgentUnavailable: "Unavailable",
  capAgentMissing: "Not installed",
  capAgentUnavailableHint: "Wrapper script or runtime is not compatible yet",
  capAgentModeSafe: "Chat only",
  capAgentModeAutoTools: "Allow tools",
  capAgentModeGroupLabel: "Tool execution permission",
  capFoldersMultiHint: "When multiple folders are shared, remote callers access each folder by its isolated alias without cross-folder traversal.",
  capNoAgents: "No local CLI agents detected.",
  capNoFolders: "No read-only folders shared yet.",
  capNoCompute: "No compute templates registered.",
  capWorkdirLabel: "Allowed working directory",
  capWorkdirPlaceholder: "Absolute path to working directory",
  capDefaultAgentLabel: "Default AI agent",
  capApplyChanges: "Save changes",
  capResetDraft: "Reset",
  capAddFolderPlaceholder: "Absolute path to share read-only",
  capAddFolderBtn: "Add folder",
  capRemoveFolder: "Remove",
  capQuotaAdvancedToggle: "Quota & timeout settings",
  capMaxBytesLabel: "Max output (bytes)",
  capTimeoutLabel: "Timeout (ms)",
  capWorkerReady: "Worker ready",
  capWorkerMissing: "Worker unavailable",
  capComputeMounted: "Mounted",
  capComputeRegistered: "Registered",
  capComputeEmpty: "Unconfigured",
  capComputeDetailTitle: "Compute template",
  capComputeStatusLabel: "Status",
  capParamWhitelist: "Parameter schema",
  capQuotaSummary: "Resource limits",
  capDraftUnsaved: "Unsaved changes",
  capSaving: "Saving…",

  settingsHeading: "Node settings",
  settingsModeSection: "Manual control plane",
  settingsModeHelp: "Connections are restricted to loopback addresses (127.0.0.1). Tokens stay in memory.",
  settingsProbeBtn: "Detect node",
  settingsConnectBtn: "Connect",
  settingsConnecting: "Connecting…",
  settingsUrlLabel: "Control URL",
  settingsTokenLabel: "Control token",
  settingsTokenPlaceholder: "Paste bearer token from control-api.json",
  settingsAppearanceSection: "Appearance & language",
  settingsThemeRow: "Theme",
  settingsLocaleRow: "Language",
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
  settingsCurrentRelayLabel: "Active relay",
  settingsRestartPassphraseLabel: "Keystore passphrase to apply & restart",
  settingsRestartPassphrasePlaceholder: "Enter local passphrase (memory-only, never stored)",
  settingsRestartApplyBtn: "Apply & restart node",
  settingsUnlockStartBtn: "Unlock & start node",
  settingsRestarting: "Starting node…",
  settingsMcpSection: "Host AI tool integration (a2a-mcp)",
  settingsMcpHelp: "Follows your active desktop relay automatically. Pick JSON (Claude/Cursor) or Codex TOML, copy, and fill in your passphrase.",
  settingsMcpFormatLabel: "MCP config format",
  settingsMcpFormatJson: "JSON",
  settingsMcpFormatToml: "Codex TOML",
  settingsMcpPathLabel: "Bundled a2a-mcp path",
  settingsMcpCopyBtn: "Copy JSON config",
  settingsMcpCopyTomlBtn: "Copy Codex TOML",
  settingsMcpCopied: "Copied",
  settingsAdvancedConnToggle: "Manual control-plane connection (developer)",

  tooltipKillEngage: "Pause node and disconnect all active remote sessions. Local keys and settings stay intact.",
  tooltipKillResume: "Resume relay connection and allow trusted devices to connect again.",
  tooltipSearch: "Open command palette",
  tooltipSettings: "Open node settings drawer",
  tooltipAuditVerified: "Every audit entry is SHA-256 hash-chained; tampering is detected immediately.",
  tooltipAuditBroken: "Audit hash chain verification failed; inspect local log integrity.",
  tooltipFolderAlias: "Remote callers access this folder via its isolated alias without cross-folder traversal.",
  tooltipAgentExecMode: "Allows your own devices (self_device) to run local commands and tools via this agent; Friends and Guests are always restricted to safe chat-only mode.",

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

  cmdDialogLabel: "Command palette",
  cmdPlaceholder: "Jump to a view or run an action…",
  cmdEmpty: "No matching commands",
  cmdNavOverview: "Go to Overview",
  cmdNavAccess: "Go to Access (Devices & Capabilities)",
  cmdNavAudit: "Go to Audit log",
  cmdOpenSettings: "Open Node settings",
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
  toastPairingVoided: "Pairing invitation revoked",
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
