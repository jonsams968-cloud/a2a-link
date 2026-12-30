#![forbid(unsafe_code)]

pub mod kernel;
pub mod storage;
mod support;
pub mod surfaces;

pub use surfaces::agents;
pub use surfaces::approval;
pub use surfaces::async_jobs;
pub use surfaces::compute;
pub use surfaces::egress_proxy;
pub use surfaces::files as surface;
pub use surfaces::guardrails;
pub use surfaces::storage_drop;
pub use surfaces::transfer;

pub use kernel::{automatic_commit_supported, reject_stale_fence};

pub use kernel::recovery::{
    commit_failure_outcome, counter_sign_receipt, reconcile_receipt, recover_commit_unknown,
    recover_missing_effect, unsigned_receipt_hash, OnlineRevocationOracle,
    PrecommitRevocationGuard, ReconciliationError, ReconciliationOutcome, RecoveryOutcome,
};

pub use kernel::dangerous::{
    CompensationExecution, DangerousExecution, DangerousRuntime, PreAuthorizedExecution,
};

pub use kernel::lightweight::{
    envelope_hash, lightweight_operation_digest, CallbackRule, DelegationParent,
    LightweightExecution, LightweightGateway, LightweightOutcome, OwnershipContext,
    SignedResourcePolicy, VerifiedRequest,
};

pub use kernel::revocation::{
    HttpRevocationOracle, OracleClientConfig, RevocationOracleRouter, DEFAULT_ORACLE_CACHE_TTL,
    DEFAULT_ORACLE_CIRCUIT_BREAKER_COOLDOWN, DEFAULT_ORACLE_CIRCUIT_BREAKER_THRESHOLD,
    DEFAULT_ORACLE_TIMEOUT,
};

pub use storage::doorbell::{
    create_signed_knock, decide_knock, decode_knock_wire, encode_knock_wire,
    export_public_agent_card, list_blocked_peers, list_pending_knocks, load_doorbell_config,
    receive_knock, save_doorbell_config, unblock_peer, verify_public_agent_card, BlockedPeerEntry,
    DoorbellConfig, KnockDecision, KnockDecisionSummary, KnockPublicView, KnockReceiveOutcome,
    KnockRequest, PendingKnock, PublicAgentCard, PublicSurfaceEntry, DEFAULT_KNOCK_COOLDOWN_SECS,
    KNOCK_WIRE_MAGIC, MAX_PENDING_KNOCKS,
};
pub use storage::keystore::{
    key_passphrase, key_passphrase_from_env, keystore_path, legacy_key_paths, scrypt, KeyStore,
    KeyStoreContext, LocalEncryptedKeyStore, ScryptParams, StoredKeys, DEFAULT_PASSPHRASE_ENV,
    KEYSTORE_FILE, PASSPHRASE_ENV_SELECTOR,
};
pub use storage::l0::{
    audit, audit_verify_incremental, audit_with_verifying_key, call, default_state_dir, find, init,
    load_stored_keys, migrate_legacy_keys, rotate_keystore_passphrase, AuditIncrementalResult,
    L0AuditSummary, L0CallSummary, L0CardFormat, L0Config, L0Error, L0InitSummary,
    L0KeyMigrationSummary, L0KeyRotationSummary, L0Result, DEFAULT_NETWORK_ID,
};
pub use storage::l0_net::{
    build_acl_filtered_discovery_projection, complete_remote_call, export_peer, find_with_peers,
    find_with_peers_filtered, import_peer, load_peers, prepare_remote_call,
    prepare_remote_call_with_epochs, prepare_remote_call_with_proof, write_restricted_state_file,
    NodeClient, NodeServer, PeerAgentSurface, PeerBundle, PeerComputeJob, PeerComputeParam,
    PeerComputeSurface, PersistentSessionClient, PreparedSessionCall, RemoteCallOutcome,
    RemoteCallRequest, RemoteCallSummary, RevocationChallengePrompt,
};
pub use storage::oracle::{
    BoundReferenceOracle, OracleIssuer, ReferenceOracle, ReferenceOracleConfig,
};
pub use storage::pairing::{
    accept_pairing_code, accept_pairing_code_deferred_audit, compute_pairing_sas,
    create_pairing_offer, create_scoped_pairing_offer, decrypt_pairing_mailbox_payload,
    encrypt_pairing_mailbox_payload, format_short_pairing_code, generate_pairing_salt_hex,
    generate_short_pairing_code, inspect_pairing_code, list_pairings, list_peers,
    load_local_node_summary, load_local_node_summary_with_key, load_node_profile,
    load_peer_metadata, node_profile_path, normalize_short_pairing_code, pairing_mailbox_id,
    pairing_owner_secret_and_hash, parse_ttl_seconds, record_local_audit_event, revoke_pairing,
    revoke_peer, revoke_peer_deferred_audit, save_node_profile, save_peer_metadata,
    update_surface_roots, validate_node_profile, validate_surface_root, LocalAuditSigner,
    LocalNodeSummary, NodeProfile, PairingAcceptSummary, PairingCreateSummary, PairingEndpoints,
    PairingKind, PairingPreview, PairingPublicView, PairingStatus, PeerMetadata, PeerRevokeSummary,
    PeerSummary, DEFAULT_PAIRING_TTL_SECONDS, MAX_PAIRING_CODE_BYTES, MAX_PAIRING_TTL_SECONDS,
    MIN_PAIRING_TTL_SECONDS, PAIRING_ACK_PREFIX, PAIRING_OFFER_PREFIX, PAIRING_PROTOCOL_VERSION,
};
pub use storage::trust::{
    authorize_and_consume_peer_acl, finalize_peer_acl_usage, normalize_peer_policy,
    peer_can_discover_surface, purge_expired_guests, reclaim_guest_peer, update_peer_policy,
    validate_peer_policy, PeerAclDecision, PeerApprovalMode, PeerPolicy, ScopedInviteGrant,
    TrustCircle, DEFAULT_GUEST_MAX_CALLS, MAX_GUEST_TTL_SECS, TRUST_CIRCLE_SPEC_VERSION,
};

pub use surfaces::agents::{
    agent_surface_config_path, build_builtin_argv, collect_search_dirs, load_agent_surface_config,
    normalize_windows_verbatim_path_str, resolve_direct_execution_target,
    resolve_direct_execution_target_for_platform, resolve_executable,
    resolve_executable_for_platform, save_agent_surface_config, validate_agent_surface_config,
    validate_controlled_workdir, validate_controlled_workdir_for_platform,
    validate_custom_agent_spec, validate_prompt, AgentAdapterKind, AgentExecutionMode,
    AgentInvokeRequest, AgentInvokeResponse, AgentProbeResult, AgentReadiness, AgentSurfaceConfig,
    AgentSurfaceError, AgentSurfaceRuntime, CustomAgentSpec, CustomPromptMode,
    DirectExecutionTarget, LocalAgentAdapter, LocalAgentRegistry, ProbeContext,
    AGENT_SURFACE_CONFIG_FILE, AGENT_SURFACE_VERSION, BUILTIN_AGENT_IDS,
    DEFAULT_AGENT_MAX_OUTPUT_BYTES, DEFAULT_AGENT_TIMEOUT_MS, MAX_AGENT_OUTPUT_BYTES,
    MAX_AGENT_PROMPT_BYTES, MAX_AGENT_TIMEOUT_MS,
};
pub use surfaces::approval::{
    compute_approval_request_hash, ApprovalAuditSink, ApprovalDecideError, ApprovalDecisionKind,
    ApprovalExecutionPrecheck, ApprovalRequestContext, ApprovalTicket, ApprovalTicketStore,
    HumanApprovalGate, HumanApprovalGateConfig, PendingApprovalView, APPROVAL_CONSUMED_NONCES_FILE,
    APPROVAL_TICKET_EXTENSION, DEFAULT_APPROVAL_TTL_SECONDS, DEFAULT_MAX_PENDING_APPROVALS,
    MAX_APPROVAL_TTL_SECONDS, MAX_PENDING_APPROVALS_LIMIT,
};
pub use surfaces::async_jobs::{
    AsyncJobKind, AsyncJobManager, AsyncJobProgress, AsyncJobRecord, AsyncJobState,
    AsyncJobsSurfaceExecutor, MAX_ACTIVE_ASYNC_JOBS, MAX_RETAINED_ASYNC_JOBS,
};
pub use surfaces::compute::{
    compute_surface_config_path, inspect_compute_jobs, load_compute_surface_config,
    save_compute_surface_config, summarize_compute_job, validate_compute_job_spec,
    validate_compute_surface_config, ComputeApprovalGate, ComputeApprovalPolicy, ComputeDevice,
    ComputeJobAdminView, ComputeJobSpec, ComputeJobSummary, ComputeParamSpec, ComputeParamSummary,
    ComputeParamType, ComputeRunResponse, ComputeSurfaceConfig, ComputeSurfaceError,
    ComputeSurfaceExecutor, ComputeSurfaceRuntime, COMPUTE_SURFACE_CONFIG_FILE,
    COMPUTE_SURFACE_VERSION, DEFAULT_COMPUTE_MAX_OUTPUT_BYTES, DEFAULT_COMPUTE_TIMEOUT_MS,
    MAX_COMPUTE_JOBS, MAX_COMPUTE_OUTPUT_BYTES, MAX_COMPUTE_PARAMS, MAX_COMPUTE_PARAM_VALUE_BYTES,
    MAX_COMPUTE_TEXT_BYTES, MAX_COMPUTE_TIMEOUT_MS,
};
pub use surfaces::egress_proxy::{
    domain_matches_allowlist, forbidden_egress_ip_reason, forbidden_ipv4_reason,
    is_bare_ip_literal, validate_and_resolve_egress, validate_domain_pattern, DnsResolver,
    EgressAuditSink, EgressBlockedEvent, EgressPolicy, LocalEgressProxy, SystemDnsResolver,
};
pub use surfaces::executor::{
    SurfaceCallerContext, SurfaceDescriptorSpec, SurfaceExecutionRequest, SurfaceExecutor,
    SurfaceKind,
};
pub use surfaces::files::{
    load_surface_descriptor, new_surface_descriptor, persist_surface_descriptor,
    resolve_surface_worker_program, surface_descriptor_path, validate_relative_path, SurfaceConfig,
    SurfaceError, SurfaceRuntime, DEFAULT_SURFACE_WORKER_BIN_ENV, SURFACE_DESCRIPTOR_FILE,
    SURFACE_WORKER_BIN_NAME,
};
pub use surfaces::guardrails::{
    controlled_agents_config_path, is_forbidden_default_browser_path_str,
    load_controlled_agents_config, redact_json_value, redact_sensitive_output,
    save_controlled_agents_config, validate_controlled_agent_profile,
    validate_isolated_profile_dir, ControlledAgentExecutor, ControlledAgentProfile,
    ControlledAgentsConfig, CONTROLLED_AGENTS_CONFIG_FILE, CONTROLLED_AGENTS_VERSION,
    MAX_CONTROLLED_AGENT_PROFILES, MAX_INTENT_BYTES,
};
pub use surfaces::storage_drop::{
    load_storage_drop_config, save_storage_drop_config, storage_drop_config_path,
    validate_storage_drop_config, DropClaimResult, DropCreateResult, DropSlotPublicView,
    DropSlotStatus, DropStorageBackend, LocalDropStorage, StorageDropConfig, StorageDropExecutor,
    DEFAULT_DROP_SLOT_BYTES, DEFAULT_DROP_TOTAL_BYTES, DEFAULT_DROP_TTL_SECS,
    MAX_DROP_CLAIM_CHUNK_BYTES, MAX_DROP_TTL_SECS, SEALED_DROP_SPEC_VERSION,
    STORAGE_DROP_CONFIG_FILE, STORAGE_DROP_VERSION,
};
pub use surfaces::transfer::{
    decrypt_sealed_bytes, encrypt_sealed_bytes, load_transfer_config, save_transfer_config,
    transfer_config_path, validate_transfer_config, DirectFetchResult, NativeHttpTransferEngine,
    SealedPushRequest, SealedTransferReceipt, TransferConfig, TransferEngine,
    TransferSurfaceExecutor, DEFAULT_SEALED_CHUNK_SIZE, DEFAULT_TRANSFER_MAX_BYTES,
    DEFAULT_TRANSFER_MAX_CONCURRENT, DEFAULT_TRANSFER_TIMEOUT_MS, MAX_SEALED_CHUNK_SIZE,
    MAX_TRANSFER_CONCURRENT, MAX_TRANSFER_TIMEOUT_MS, MIN_SEALED_CHUNK_SIZE, SEALED_HEADER_LEN,
    SEALED_STREAM_MAGIC, SEALED_STREAM_VERSION, TRANSFER_CONFIG_FILE, TRANSFER_CONFIG_VERSION,
};
