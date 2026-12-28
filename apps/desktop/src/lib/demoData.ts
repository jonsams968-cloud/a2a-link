import type {
  AgentsResponse,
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

function isoOffset(msDelta: number): string {
  return new Date(Date.now() + msDelta).toISOString();
}

export function createDemoApproval(seq: number): PendingApproval {
  const templates = [
    {
      job_id: "local-whisper-transcribe",
      caller_org_id: "org:macbook-studio",
      caller_principal_id: "studio-macbook",
      caller_harness_id: "claude-code",
      device: "gpu:0",
      device_label: "NVIDIA RTX 4090",
      params_summary: {
        input_clip: "meeting-sync-04.wav",
        model: "whisper-large-v3",
        language: "zh",
      },
    },
    {
      job_id: "local-subtitle-extract",
      caller_org_id: "org:linux-builder",
      caller_principal_id: "build-linux",
      caller_harness_id: "codex-cli",
      device: "gpu:0",
      device_label: "NVIDIA RTX 4090",
      params_summary: {
        input_video: "product-walkthrough.mp4",
        language: "zh",
        format: "srt",
      },
    },
    {
      job_id: "local-ocr-batch",
      caller_org_id: "org:macbook-studio",
      caller_principal_id: "studio-macbook",
      caller_harness_id: "claude-code",
      device: "cpu",
      device_label: "Local CPU Worker",
      params_summary: {
        source_dir: "invoices-q4",
        batch_size: 16,
        language: "zh",
      },
    },
  ];
  const tpl = templates[(seq - 1) % templates.length];
  // 5-minute TTL in sample mode so users can inspect comfortably without premature expiry
  const ttlMs = 300_000;
  return {
    approval_id: `apr_sample_${String(seq).padStart(3, "0")}`,
    operation: "compute.run_job",
    job_id: tpl.job_id,
    caller_org_id: tpl.caller_org_id,
    caller_principal_id: tpl.caller_principal_id,
    caller_harness_id: tpl.caller_harness_id,
    caller_instance_id: `inst-studio-${seq}`,
    device: tpl.device,
    device_label: tpl.device_label,
    request_hash: `sha256:9f4c2b8e110d7a${seq}53e4a92c1b07f442a8e61`,
    params_summary: tpl.params_summary,
    expires_at: isoOffset(ttlMs),
    remaining_ms: ttlMs,
    total_ttl_ms: ttlMs,
  };
}

export function createInitialDemoStore(): DemoStore {
  return {
    status: {
      node: {
        org_id: "org:workstation-local",
        principal_id: "workstation-local",
        harness_id: "a2a-desktop",
        network_id: "net:local-mesh",
        org_key_id: "ed25519:a9c31f",
        org_key_fingerprint: "SHA256:4e9c7a12f8b031d6c5e1a9b7208f1c4d",
        cards_count: 3,
      },
      relay: {
        configured: true,
        state: "connected",
        relay_url: "wss://relay.a2a-link.local",
        reconnect_attempts: 0,
        updated_at: isoOffset(-35_000),
      },
      oracle: {
        configured: true,
        with_local_oracle: true,
        local_oracle_url: "http://127.0.0.1:8788",
        endpoints: ["http://127.0.0.1:8788"],
      },
      kill_switch: {
        active: false,
      },
      sessions: {
        active_server_sessions: 2,
      },
      counts: {
        peers: 2,
        selected_agents: 2,
        surface_roots: 2,
        compute_jobs: 3,
        pending_approvals: 2,
      },
    },
    approvals: [createDemoApproval(1), createDemoApproval(2)],
    peers: [
      {
        org_id: "org:macbook-studio",
        principal_id: "studio-macbook",
        harness_id: "claude-code",
        instance_id: "inst-macbook-01",
        org_key_id: "ed25519:7a1b2c",
        network_id: "net:local-mesh",
        key_fingerprint: "SHA256:88f12c9b4d0e71a23f9a1c4b22801e5a",
        cards_count: 3,
        online: true,
        surface_descriptor: { mode: "read_only" },
        agent_surface: { selected_agents: ["claude", "codex"] },
        compute_surface: { jobs: [{ id: "local-whisper-transcribe" }] },
      },
      {
        org_id: "org:linux-builder",
        principal_id: "build-linux",
        harness_id: "codex-cli",
        instance_id: "inst-linux-02",
        org_key_id: "ed25519:3f9e0a",
        network_id: "net:local-mesh",
        key_fingerprint: "SHA256:1b4a6c2e9f083d1a5e7c9b04821a7d3f",
        cards_count: 2,
        online: true,
        surface_descriptor: { mode: "read_only" },
        compute_surface: { jobs: [{ id: "local-subtitle-extract" }] },
      },
    ],
    pairings: [],
    agents: {
      allowed_workdir: "/workspace/a2a-link",
      default_agent: "claude",
      agents: [
        {
          id: "claude",
          display_name: "Claude Code",
          installed: true,
          selected: true,
          default: true,
          readiness: "ready",
          version: "1.0.32",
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
          version: "0.9.1",
        },
      ],
    },
    surfaces: {
      surface_roots: ["/workspace/a2a-link/docs", "/workspace/a2a-link/spec"],
      max_output_bytes: 262144,
      timeout_ms: 15000,
      worker_available: true,
      surface_descriptor: {
        descriptor_id: "surf_sample_01",
        mode: "read_only",
        expires_at: isoOffset(3_600_000),
      },
    },
    compute: {
      configured: true,
      active_on_node: true,
      jobs: [
        {
          id: "local-whisper-transcribe",
          device: "gpu:0",
          device_label: "NVIDIA RTX 4090",
          approval_policy: "require_approval",
          ready: true,
          timeout_ms: 120_000,
          max_output_bytes: 524_288,
          description: "Whisper Large v3 离线音频转写模板",
          params: [
            { name: "input_clip", param_type: "string", required: true },
            { name: "model", param_type: "string", required: false },
            { name: "language", param_type: "string", required: false },
          ],
        },
        {
          id: "local-subtitle-extract",
          device: "gpu:0",
          device_label: "NVIDIA RTX 4090",
          approval_policy: "require_approval",
          ready: true,
          timeout_ms: 90_000,
          max_output_bytes: 262_144,
          description: "从本地视频文件提取时间轴字幕",
          params: [
            { name: "input_video", param_type: "string", required: true },
            { name: "format", param_type: "string", required: false },
          ],
        },
        {
          id: "local-embedding-index",
          device: "cpu",
          device_label: "Local CPU Worker",
          approval_policy: "read_only_controlled",
          ready: true,
          timeout_ms: 45_000,
          max_output_bytes: 131_072,
          description: "只读受控向量检索索引查询",
          params: [{ name: "source_dir", param_type: "string", required: true }],
        },
      ],
    },
    audit: {
      verified: true,
      total_events: 7,
      last_event_hash: "sha256:7d3f1a9c0e4b28a1f6c92d8e44b107a2",
      events: [
        {
          sequence: 107,
          event: {
            event_name: "approval.requested",
            occurred_at: isoOffset(-90_000),
            actor: {
              org_id: "org:macbook-studio",
              principal_id: "studio-macbook",
              harness_id: "claude-code",
            },
            task_id: "task_107",
            trace_id: "tr_88c1a2",
            event_hash: "sha256:7d3f1a9c0e4b28a1f6c92d8e44b107a2",
          },
        },
        {
          sequence: 106,
          event: {
            event_name: "cap.invoke.succeeded",
            occurred_at: isoOffset(-320_000),
            actor: {
              org_id: "org:macbook-studio",
              principal_id: "studio-macbook",
              harness_id: "claude-code",
            },
            task_id: "task_106",
            trace_id: "tr_88c0f9",
            event_hash: "sha256:5b1e9d40c2a73e8b12f4a8c09d32e10a",
          },
          receipt: { task_state: "succeeded" },
        },
        {
          sequence: 105,
          event: {
            event_name: "approval.ticket_issued",
            occurred_at: isoOffset(-740_000),
            actor: {
              org_id: "org:linux-builder",
              principal_id: "build-linux",
              harness_id: "codex-cli",
            },
            task_id: "task_105",
            trace_id: "tr_88bf10",
            event_hash: "sha256:3a9c2e81f0d45b2c91a8e7d634f2c1b0",
          },
          receipt: { task_state: "succeeded" },
        },
        {
          sequence: 104,
          event: {
            event_name: "cap.invoke.denied",
            occurred_at: isoOffset(-1_920_000),
            actor: {
              org_id: "org:macbook-studio",
              principal_id: "studio-macbook",
              harness_id: "claude-code",
            },
            task_id: "task_104",
            trace_id: "tr_88bd42",
            event_hash: "sha256:2f8b0c41e9a17d6c35f2b4a809c7e21d",
          },
          receipt: { task_state: "failed", error_code: "PATH_OUTSIDE_SURFACE_ROOT" },
        },
        {
          sequence: 103,
          event: {
            event_name: "control.surfaces_updated",
            occurred_at: isoOffset(-2_700_000),
            actor: {
              org_id: "org:workstation-local",
              principal_id: "workstation-local",
              harness_id: "a2a-desktop",
            },
            event_hash: "sha256:9c4d1f72a3e80b5f19c2d6e481a0b7c3",
          },
        },
        {
          sequence: 102,
          event: {
            event_name: "peer.paired",
            occurred_at: isoOffset(-3_900_000),
            actor: {
              org_id: "org:linux-builder",
              principal_id: "build-linux",
              harness_id: "codex-cli",
            },
            event_hash: "sha256:1e6a8b53d2c94f7a08e1b3c572d9f4a1",
          },
        },
        {
          sequence: 101,
          event: {
            event_name: "control.agents_updated",
            occurred_at: isoOffset(-5_400_000),
            actor: {
              org_id: "org:workstation-local",
              principal_id: "workstation-local",
              harness_id: "a2a-desktop",
            },
            event_hash: "sha256:6a2f9e14c8b73d0a51e4f8c290b6a3d5",
          },
        },
      ],
    },
  };
}
