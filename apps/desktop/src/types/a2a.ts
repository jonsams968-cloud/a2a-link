export type NavSection = "overview" | "access" | "audit";
export type AppTheme = "light" | "dark";
export type AppLocale = "zh-CN" | "en";
export type SseConnectionState = "connected" | "reconnecting" | "offline" | "unauthorized";
export type TrustCircle = "self_device" | "friend" | "guest";
export type AgentExecutionMode = "safe" | "auto_tools";
export type StandardSurfaceKind = "data" | "controlled_agent" | "transfer" | "storage_drop" | "compute";
export type PeerApprovalMode = "always_ask" | "auto_read_only" | "bounded_budget";

export interface NodeSummary {
  org_id: string;
  principal_id: string;
  harness_id: string;
  network_id?: string;
  org_key_id?: string;
  org_key_fingerprint?: string;
  cards_count?: number;
}

export interface RelayStatus {
  configured: boolean;
  state: string;
  relay_url?: string;
  reconnect_attempts: number;
  last_error?: string;
  updated_at?: string;
}

export interface OracleStatus {
  configured: boolean;
  with_local_oracle: boolean;
  local_oracle_url?: string;
  endpoints: string[];
}

export interface KillSwitchState {
  active: boolean;
  reason?: string;
  updated_at?: string;
}

export interface NodeStatusResponse {
  node: NodeSummary;
  relay: RelayStatus;
  oracle: OracleStatus;
  kill_switch: KillSwitchState;
  sessions: {
    active_server_sessions: number;
  };
  counts: {
    peers: number;
    selected_agents: number;
    surface_roots: number;
    compute_jobs: number;
    pending_approvals: number;
    pending_knocks?: number;
    active_jobs?: number;
    controlled_agent_profiles?: number;
  };
}

export interface PendingApproval {
  approval_id: string;
  operation: string;
  job_id?: string;
  caller_org_id: string;
  caller_principal_id?: string;
  caller_harness_id?: string;
  caller_instance_id?: string;
  device?: string;
  device_label?: string;
  request_hash?: string;
  params_summary?: Record<string, unknown>;
  expires_at: string;
  remaining_ms?: number;
  total_ttl_ms?: number;
}

export interface PeerPolicy {
  allowed_surface_kinds: StandardSurfaceKind[];
  allowed_surface_ids: string[];
  approval_mode: PeerApprovalMode;
  max_calls?: number;
  used_calls?: number;
  max_bytes?: number;
  used_bytes?: number;
  expires_at?: string;
  label?: string;
}

export interface PeerMetadata {
  relay_url?: string;
  oracle_url?: string;
  paired_at?: string;
  pairing_id?: string;
  circle?: TrustCircle;
  label?: string;
  policy?: PeerPolicy;
}

export interface TrustedPeer {
  org_id: string;
  principal_id?: string;
  harness_id?: string;
  instance_id?: string;
  org_key_id?: string;
  network_id?: string;
  key_fingerprint?: string;
  cards_count?: number;
  online?: boolean;
  metadata?: PeerMetadata;
  surface_descriptor?: unknown;
  agent_surface?: {
    selected_agents?: string[];
  };
  compute_surface?: {
    jobs?: unknown[];
  };
}

export interface PendingKnock {
  knock_id: string;
  sender_org_id: string;
  sender_key_fingerprint: string;
  sender_name: string;
  message: string;
  requested_surface_kind: StandardSurfaceKind;
  requested_surface_id: string;
  requested_purpose: string;
  received_at: string;
  has_peer_bundle?: boolean;
}

export interface PublicSurfaceEntry {
  surface_kind: StandardSurfaceKind;
  surface_id: string;
  title: string;
  summary: string;
  public_discoverable: boolean;
}

export interface DoorbellConfig {
  version: number;
  enabled: boolean;
  public_relay_hint?: string;
  cooldown_secs: number;
  max_pending: number;
  public_surfaces: PublicSurfaceEntry[];
}

export interface BlockedPeerEntry {
  key_fingerprint: string;
  org_id: string;
  blocked_at: string;
  reason?: string;
}

export interface PublicAgentCard {
  org_id: string;
  key_fingerprint: string;
  public_relay_hint?: string;
  public_surfaces: PublicSurfaceEntry[];
  expires_at: string;
}

export interface DoorbellResponse {
  config: DoorbellConfig;
  blocked_peers: BlockedPeerEntry[];
  public_card?: PublicAgentCard | null;
}

export interface ControlledAgentProfile {
  id: string;
  agent_id: string;
  workdir: string;
  isolated_profile_dir?: string;
  allowed_domains: string[];
  require_approval: boolean;
  public_discoverable?: boolean;
  timeout_ms: number;
  max_output_bytes: number;
  description?: string;
}

export interface ControlledAgentsResponse {
  profiles: ControlledAgentProfile[];
  active_on_node: boolean;
  egress_proxy_enforced: boolean;
}

export interface TransferConfig {
  version: string;
  enabled: boolean;
  max_bytes: number;
  max_concurrent: number;
  timeout_ms: number;
  default_chunk_size: number;
  allow_loopback_for_test?: boolean;
  public_discoverable?: boolean;
}

export interface TransferResponse {
  config: TransferConfig;
  active_on_node: boolean;
  engine: string;
}

export interface StorageDropConfig {
  version: string;
  enabled: boolean;
  root_dir?: string;
  max_total_bytes: number;
  max_slot_bytes: number;
  default_ttl_secs: number;
  listen_addr: string;
  public_discoverable?: boolean;
}

export interface StorageDropResponse {
  config: StorageDropConfig;
  active_on_node: boolean;
  backend: string;
  used_bytes: number;
  upload_base_url?: string;
  slots: Array<{
    claim_id: string;
    owner_org_id: string;
    cipher_bytes: number;
    max_bytes: number;
    status: string;
    expires_at: string;
  }>;
}

export interface AsyncJobProgress {
  bytes_done: number;
  total_bytes?: number;
  speed_bps: number;
  stage: string;
  sha256?: string;
}

export interface AsyncJobRecord {
  job_id: string;
  trace_id: string;
  kind: "controlled_agent" | "transfer" | "compute";
  caller_org_id: string;
  target_summary: string;
  state:
    | "queued"
    | "waiting_approval"
    | "running"
    | "verifying"
    | "completed"
    | "failed"
    | "cancelled"
    | "expired";
  progress: AsyncJobProgress;
  error?: string;
  created_at: string;
  updated_at: string;
  completed_at?: string;
}

export interface JobsResponse {
  jobs: AsyncJobRecord[];
  active_count: number;
}

export interface PairingRecord {
  pairing_id: string;
  kind: string;
  status: string;
  expired?: boolean;
  expires_at: string;
  peer_org_id?: string;
}

export interface DiscoveredAgent {
  id: string;
  display_name?: string;
  kind?: "builtin" | "custom";
  installed: boolean;
  selected: boolean;
  default?: boolean;
  readiness?: string;
  version?: string;
  execution_mode?: AgentExecutionMode;
}

export interface AgentsResponse {
  agents: DiscoveredAgent[];
  allowed_workdir?: string;
  default_agent?: string;
  agent_execution_modes?: Record<string, AgentExecutionMode>;
}

export interface SurfacesResponse {
  surface_roots: string[];
  max_output_bytes?: number;
  timeout_ms?: number;
  worker_available: boolean;
  surface_descriptor?: {
    descriptor_id?: string;
    mode?: string;
    expires_at?: string;
  };
}

export interface ComputeParamSpec {
  name: string;
  param_type: string;
  required?: boolean;
}

export interface ComputeJobSummary {
  id: string;
  device: string;
  device_label?: string;
  approval_policy: string;
  ready: boolean;
  timeout_ms: number;
  max_output_bytes: number;
  params?: ComputeParamSpec[];
  description?: string;
}

export interface ComputeResponse {
  configured: boolean;
  active_on_node: boolean;
  jobs: ComputeJobSummary[];
}

export interface AuditActor {
  org_id?: string;
  principal_id?: string;
  harness_id?: string;
  instance_id?: string;
}

export interface AuditEventPayload {
  event_name: string;
  occurred_at: string;
  actor?: AuditActor;
  task_id?: string;
  trace_id?: string;
  retention_class?: string;
  event_hash?: string;
  details?: Record<string, unknown>;
}

export interface AuditReceiptSummary {
  task_state: string;
  error_code?: string;
}

export interface AuditEventRow {
  sequence: number;
  event: AuditEventPayload;
  receipt?: AuditReceiptSummary;
  isNew?: boolean;
}

export interface AuditResponse {
  verified: boolean;
  total_events: number;
  last_event_hash?: string;
  events: AuditEventRow[];
}

export interface ControlApiDiscovery {
  found: boolean;
  state_dir: string;
  info_path: string;
  url?: string;
  pid?: number;
  org_id?: string;
  started_at?: string;
  error?: string;
}

export interface ConnectionProbeResult {
  connected: boolean;
  url?: string;
  discovery?: ControlApiDiscovery;
  status?: NodeStatusResponse;
  error?: string;
}

export type BootstrapStage = "live" | "needs_setup" | "needs_unlock";
export type StartupMode = "local_quickstart" | "cross_device";

export interface BootstrapStatus {
  stage: BootstrapStage;
  initialized: boolean;
  managed_running: boolean;
  managed_relay_running: boolean;
  state_dir: string;
  suggested_org: string;
  suggested_principal: string;
  configured_org_id?: string;
  configured_principal_id?: string;
  configured_relay_url?: string;
  configured_relay_mode?: StartupMode;
  allow_insecure_loopback: boolean;
  with_local_oracle: boolean;
  sidecars_ready: boolean;
  sidecar_error?: string;
  mcp_sidecar_path?: string;
  mcp_config_json: string;
  mcp_config_toml?: string;
}

export interface PairingPeerPreview {
  kind: string;
  pairing_id: string;
  peer_org_id: string;
  peer_principal_id: string;
  peer_harness_id: string;
  peer_org_public_key: string;
  peer_key_fingerprint: string;
  cards_count: number;
  issued_at: string;
  expires_at: string;
  endpoints: {
    relay_url?: string;
    oracle_url?: string;
  };
  sas: string;
}

export interface PairingStartResponse {
  ok?: boolean;
  mode: "relay_one_step" | "offline_only";
  fallback_reason?: string;
  pairing_id: string;
  short_code?: string;
  formatted_short_code?: string;
  code: string;
  issued_at: string;
  expires_at: string;
  ttl_seconds: number;
  endpoints?: {
    relay_url?: string;
    oracle_url?: string;
  };
  org_id?: string;
  local_fingerprint?: string;
}

export interface PairingPollResponse {
  ok?: boolean;
  status: "waiting" | "awaiting_confirm" | "completed" | "expired";
  pairing_id: string;
  expires_at?: string;
  peer?: PairingPeerPreview;
  sas?: string;
}

export interface PairingLookupResponse {
  ok?: boolean;
  pairing_id: string;
  peer: PairingPeerPreview;
  sas: string;
}

export interface PairingRespondResponse {
  ok?: boolean;
  pairing_id: string;
  peer_org_id: string;
  imported_cards?: number;
  sas?: string;
  ack_uploaded?: boolean;
  ack_upload_error?: string;
  ack_code?: string;
}

export interface PairingConfirmResponse {
  ok?: boolean;
  pairing_id: string;
  peer_org_id: string;
  imported_cards?: number;
}
