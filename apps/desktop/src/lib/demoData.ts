import type {
  AgentsResponse,
  AuditEventRow,
  AuditResponse,
  ComputeResponse,
  NodeStatusResponse,
  PairingRecord,
  PendingApproval,
  SurfacesResponse,
  TrustedPeer,
} from "../types/a2a";

export interface DemoStore {
  status: NodeStatusResponse;
  approvals: PendingApproval[];
  peers: TrustedPeer[];
  pairings: PairingRecord[];
  agents: AgentsResponse;
  surfaces: SurfacesResponse;
  compute: ComputeResponse;
  audit: AuditResponse;
}

function isoAgo(secondsAgo: number): string {
  return new Date(Date.now() - secondsAgo * 1000).toISOString();
}

export function createDemoApproval(seq = 1): PendingApproval {
  const ttlMs = 55_000;
  return {
    approval_id: `apr_demo_${Date.now().toString(36)}_${seq}`,
    operation: "compute.run_job",
    job_id: seq % 2 === 1 ? "local-whisper-transcribe" : "cuda-vlm-caption",
    caller_org_id: "org:macbook-studio",
    caller_principal_id: "alice",
    caller_harness_id: "claude-code",
    caller_instance_id: "inst-mbp-9f2a",
    device: "gpu:0",
    device_label: "NVIDIA RTX 4090 · 本机算力面",
    request_hash: `sha256:9f84c2e1b7a0...${seq}e4b`,
    params_summary:
      seq % 2 === 1
        ? {
            input_clip: "meeting-sync-04.wav",
            model: "whisper-large-v3",
            language: "zh",
            max_duration_s: 180,
          }
        : {
            image_batch: "storyboard-frame-12.png",
            model: "qwen2-vl-7b-q4",
            max_tokens: 512,
          },
    expires_at: new Date(Date.now() + ttlMs).toISOString(),
    remaining_ms: ttlMs,
    total_ttl_ms: ttlMs,
  };
}

export function createInitialDemoStore(): DemoStore {
  const initialApproval = createDemoApproval(1);

  const auditEvents: AuditEventRow[] = [
    {
      sequence: 108,
      event: {
        event_name: "approval.requested",
        occurred_at: isoAgo(8),
        actor: {
          org_id: "org:macbook-studio",
          principal_id: "alice",
          harness_id: "claude-code",
          instance_id: "inst-mbp-9f2a",
        },
        task_id: "task_9941_whisper",
        trace_id: "tr_88a12f0c",
        event_hash: "sha256:7d3b9e82c10a9442a7f08e12b6511c290a7b3f1e5a8c9d01",
      },
    },
    {
      sequence: 107,
      event: {
        event_name: "cap.invoke.succeeded",
        occurred_at: isoAgo(195),
        actor: {
          org_id: "org:macbook-studio",
          principal_id: "alice",
          harness_id: "claude-code",
        },
        task_id: "task_9938_read",
        trace_id: "tr_88a11c40",
        event_hash: "sha256:3c91a442d81f62b00f8e1a9d4129b7a2c88e0115f4d21e88",
      },
      receipt: {
        task_state: "succeeded",
      },
    },
    {
      sequence: 106,
      event: {
        event_name: "approval.granted",
        occurred_at: isoAgo(640),
        actor: {
          org_id: "org:ipad-field",
          principal_id: "dick",
          harness_id: "cursor",
        },
        task_id: "task_9929_vlm",
        trace_id: "tr_88a0e911",
        event_hash: "sha256:b5e01829c3a74901e2b8f77d01a34e1190c82b1d7f44a002",
      },
      receipt: {
        task_state: "succeeded",
      },
    },
    {
      sequence: 105,
      event: {
        event_name: "cap.invoke.denied",
        occurred_at: isoAgo(1820),
        actor: {
          org_id: "org:macbook-studio",
          principal_id: "alice",
          harness_id: "claude-code",
        },
        task_id: "task_9914_blocked",
        trace_id: "tr_88a0a102",
        event_hash: "sha256:1a09f773c22b84119d01a7e2c33f9045a11c88b2e4410d99",
      },
      receipt: {
        task_state: "failed",
        error_code: "PATH_OUTSIDE_SURFACE_ROOT",
      },
    },
    {
      sequence: 104,
      event: {
        event_name: "peer.pairing.accepted",
        occurred_at: isoAgo(5400),
        actor: {
          org_id: "org:ipad-field",
          principal_id: "dick",
          harness_id: "cursor",
        },
        trace_id: "tr_88a02100",
        event_hash: "sha256:6f22c910a8e1772b90c1a33d55e88012b7c44109f2a31b04",
      },
    },
  ];

  return {
    status: {
      node: {
        org_id: "org:workstation-local",
        principal_id: "dick",
        harness_id: "a2a-desktop",
        network_id: "net:a2a-mainnet-v05",
        org_key_id: "ed25519:k9x2m7",
        org_key_fingerprint: "SHA256:qL8v+4xM9zR2kN7wT1pP5cE8bV3dY6hJ0uK4sA9nQ2c",
        cards_count: 3,
      },
      relay: {
        configured: true,
        state: "connected",
        relay_url: "wss://relay.a2a-link.local/v02",
        reconnect_attempts: 0,
        updated_at: isoAgo(15),
      },
      oracle: {
        configured: true,
        with_local_oracle: true,
        local_oracle_url: "http://127.0.0.1:41900",
        endpoints: ["http://127.0.0.1:41900"],
      },
      kill_switch: {
        active: false,
        updated_at: isoAgo(7200),
      },
      sessions: {
        active_server_sessions: 2,
      },
      counts: {
        peers: 2,
        selected_agents: 2,
        surface_roots: 2,
        compute_jobs: 2,
        pending_approvals: 1,
      },
    },
    approvals: [initialApproval],
    peers: [
      {
        org_id: "org:macbook-studio",
        principal_id: "alice",
        harness_id: "claude-code",
        network_id: "net:a2a-mainnet-v05",
        key_fingerprint: "SHA256:mK4tR9xP2vB7nQ1wE6yU8iO0pA3sD5fG7hJ9kL2zX4c",
        cards_count: 2,
        online: true,
        surface_descriptor: { mode: "read_only" },
        agent_surface: { selected_agents: ["claude-code", "codex"] },
        compute_surface: { jobs: [{ id: "local-whisper-transcribe" }] },
      },
      {
        org_id: "org:ipad-field",
        principal_id: "dick",
        harness_id: "cursor",
        network_id: "net:a2a-mainnet-v05",
        key_fingerprint: "SHA256:nZ8bV3cX6zA1sD4fG7hJ0kL2mN5pQ8rT1wY4uI7oP9a",
        cards_count: 1,
        online: false,
        surface_descriptor: { mode: "read_only" },
      },
    ],
    pairings: [
      {
        pairing_id: "pair_demo_8f2a",
        kind: "offer",
        status: "accepted",
        expires_at: isoAgo(5200),
        peer_org_id: "org:ipad-field",
      },
    ],
    agents: {
      allowed_workdir: "/workspace/a2a-shared-sandbox",
      default_agent: "claude",
      agents: [
        {
          id: "claude",
          display_name: "Claude Code CLI",
          installed: true,
          selected: true,
          default: true,
          readiness: "ready",
          version: "1.0.48",
        },
        {
          id: "codex",
          display_name: "OpenAI Codex CLI",
          installed: true,
          selected: true,
          default: false,
          readiness: "ready",
          version: "0.24.0",
        },
        {
          id: "gemini",
          display_name: "Gemini CLI",
          installed: true,
          selected: false,
          default: false,
          readiness: "ready",
          version: "0.9.2",
        },
      ],
    },
    surfaces: {
      surface_roots: ["/Users/dick/Projects/drama-scripts", "/Users/dick/SharedAssets/public"],
      max_output_bytes: 262144,
      timeout_ms: 15000,
      worker_available: true,
      surface_descriptor: {
        descriptor_id: "desc_ro_9941",
        mode: "read_only_sandbox",
        expires_at: new Date(Date.now() + 86_400_000).toISOString(),
      },
    },
    compute: {
      configured: true,
      active_on_node: true,
      jobs: [
        {
          id: "local-whisper-transcribe",
          device: "gpu:0",
          device_label: "RTX 4090 (24GB)",
          approval_policy: "require_human_approval",
          ready: true,
          timeout_ms: 120000,
          max_output_bytes: 131072,
          params: [
            { name: "input_clip", param_type: "filename", required: true },
            { name: "model", param_type: "enum", required: false },
            { name: "language", param_type: "string", required: false },
          ],
          description: "本地音频转写（仅限受控音频目录与固定参数白名单）",
        },
        {
          id: "cuda-vlm-caption",
          device: "gpu:0",
          device_label: "RTX 4090 (24GB)",
          approval_policy: "read_only_controlled",
          ready: true,
          timeout_ms: 45000,
          max_output_bytes: 65536,
          params: [
            { name: "image_batch", param_type: "filename", required: true },
            { name: "max_tokens", param_type: "integer", required: false },
          ],
          description: "本地多模态分镜帧打标（只读受控推理模板）",
        },
      ],
    },
    audit: {
      verified: true,
      total_events: auditEvents.length,
      last_event_hash: auditEvents[0].event.event_hash,
      events: auditEvents,
    },
  };
}
