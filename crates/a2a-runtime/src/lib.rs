#![forbid(unsafe_code)]

pub mod kernel;
pub mod storage;
mod support;
pub mod surfaces;

pub use surfaces::agents;
pub use surfaces::approval;
pub use surfaces::compute;
pub use surfaces::files as surface;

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
    complete_remote_call, export_peer, find_with_peers, import_peer, load_peers,
    prepare_remote_call, prepare_remote_call_with_epochs, prepare_remote_call_with_proof,
    write_restricted_state_file, NodeClient, NodeServer, PeerAgentSurface, PeerBundle,
    PeerComputeJob, PeerComputeParam, PeerComputeSurface, PersistentSessionClient,
    PreparedSessionCall, RemoteCallOutcome, RemoteCallRequest, RemoteCallSummary,
    RevocationChallengePrompt,
};
pub use storage::oracle::{
    BoundReferenceOracle, OracleIssuer, ReferenceOracle, ReferenceOracleConfig,
};
pub use storage::pairing::{
    accept_pairing_code, accept_pairing_code_deferred_audit, create_pairing_offer, list_pairings,
    list_peers, load_local_node_summary, load_local_node_summary_with_key, load_node_profile,
    node_profile_path, parse_ttl_seconds, record_local_audit_event, revoke_pairing, revoke_peer,
    revoke_peer_deferred_audit, save_node_profile, update_surface_roots, validate_node_profile,
    validate_surface_root, LocalAuditSigner, LocalNodeSummary, NodeProfile, PairingAcceptSummary,
    PairingCreateSummary, PairingEndpoints, PairingKind, PairingPublicView, PairingStatus,
    PeerMetadata, PeerRevokeSummary, PeerSummary, DEFAULT_PAIRING_TTL_SECONDS,
    MAX_PAIRING_CODE_BYTES, MAX_PAIRING_TTL_SECONDS, MIN_PAIRING_TTL_SECONDS, PAIRING_ACK_PREFIX,
    PAIRING_OFFER_PREFIX, PAIRING_PROTOCOL_VERSION,
};

pub use surfaces::agents::{
    agent_surface_config_path, collect_search_dirs, load_agent_surface_config,
    normalize_windows_verbatim_path_str, resolve_direct_execution_target,
    resolve_direct_execution_target_for_platform, resolve_executable,
    resolve_executable_for_platform, save_agent_surface_config, validate_agent_surface_config,
    validate_controlled_workdir, validate_controlled_workdir_for_platform,
    validate_custom_agent_spec, validate_prompt, AgentAdapterKind, AgentInvokeRequest,
    AgentInvokeResponse, AgentProbeResult, AgentReadiness, AgentSurfaceConfig, AgentSurfaceError,
    AgentSurfaceRuntime, CustomAgentSpec, CustomPromptMode, DirectExecutionTarget,
    LocalAgentAdapter, LocalAgentRegistry, ProbeContext, AGENT_SURFACE_CONFIG_FILE,
    AGENT_SURFACE_VERSION, BUILTIN_AGENT_IDS, DEFAULT_AGENT_MAX_OUTPUT_BYTES,
    DEFAULT_AGENT_TIMEOUT_MS, MAX_AGENT_OUTPUT_BYTES, MAX_AGENT_PROMPT_BYTES, MAX_AGENT_TIMEOUT_MS,
};
pub use surfaces::approval::{
    compute_approval_request_hash, ApprovalAuditSink, ApprovalDecideError, ApprovalDecisionKind,
    ApprovalExecutionPrecheck, ApprovalRequestContext, ApprovalTicket, ApprovalTicketStore,
    HumanApprovalGate, HumanApprovalGateConfig, PendingApprovalView, APPROVAL_CONSUMED_NONCES_FILE,
    APPROVAL_TICKET_EXTENSION, DEFAULT_APPROVAL_TTL_SECONDS, DEFAULT_MAX_PENDING_APPROVALS,
    MAX_APPROVAL_TTL_SECONDS, MAX_PENDING_APPROVALS_LIMIT,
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
