export type NavSection = "approvals" | "audit" | "devices" | "capabilities" | "settings";
export type AppMode = "live" | "demo";
export type AppTheme = "light" | "dark";
export type AppLocale = "zh-CN" | "en";
export type SseConnectionState = "connected" | "reconnecting" | "offline" | "unauthorized";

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
  surface_descriptor?: unknown;
  agent_surface?: {
    selected_agents?: string[];
  };
  compute_surface?: {
    jobs?: unknown[];
  };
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
  installed: boolean;
  selected: boolean;
  default?: boolean;
  readiness?: string;
  version?: string;
}

export interface AgentsResponse {
  agents: DiscoveredAgent[];
  allowed_workdir?: string;
  default_agent?: string;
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
  mode: AppMode;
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
  allow_insecure_loopback: boolean;
  with_local_oracle: boolean;
  sidecars_ready: boolean;
  sidecar_error?: string;
  mcp_sidecar_path?: string;
  mcp_config_json: string;
}
