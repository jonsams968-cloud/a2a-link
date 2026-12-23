#![forbid(unsafe_code)]

pub mod agents;
mod dangerous;
mod keystore;
mod l0;
mod l0_net;
mod lightweight;
mod oracle;
mod recovery;
mod revocation;
pub mod surface;

pub use agents::{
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

pub use recovery::{
    commit_failure_outcome, counter_sign_receipt, reconcile_receipt, recover_commit_unknown,
    recover_missing_effect, unsigned_receipt_hash, OnlineRevocationOracle,
    PrecommitRevocationGuard, ReconciliationError, ReconciliationOutcome, RecoveryOutcome,
};

pub use dangerous::{
    CompensationExecution, DangerousExecution, DangerousRuntime, PreAuthorizedExecution,
};

pub use keystore::{
    key_passphrase, key_passphrase_from_env, keystore_path, legacy_key_paths, scrypt, KeyStore,
    KeyStoreContext, LocalEncryptedKeyStore, ScryptParams, StoredKeys, DEFAULT_PASSPHRASE_ENV,
    KEYSTORE_FILE, PASSPHRASE_ENV_SELECTOR,
};
pub use l0::{
    audit, call, default_state_dir, find, init, load_stored_keys, migrate_legacy_keys,
    rotate_keystore_passphrase, L0AuditSummary, L0CallSummary, L0CardFormat, L0Config, L0Error,
    L0InitSummary, L0KeyMigrationSummary, L0KeyRotationSummary, L0Result, DEFAULT_NETWORK_ID,
};
pub use l0_net::{
    complete_remote_call, export_peer, find_with_peers, import_peer, load_peers,
    prepare_remote_call, prepare_remote_call_with_epochs, prepare_remote_call_with_proof,
    NodeServer, PeerBundle, RemoteCallRequest,
};
pub use oracle::{BoundReferenceOracle, OracleIssuer, ReferenceOracle, ReferenceOracleConfig};
pub use revocation::{
    HttpRevocationOracle, OracleClientConfig, RevocationOracleRouter, DEFAULT_ORACLE_CACHE_TTL,
    DEFAULT_ORACLE_CIRCUIT_BREAKER_COOLDOWN, DEFAULT_ORACLE_CIRCUIT_BREAKER_THRESHOLD,
    DEFAULT_ORACLE_TIMEOUT,
};
pub use surface::{
    load_surface_descriptor, new_surface_descriptor, persist_surface_descriptor, run_worker_stdio,
    surface_descriptor_path, validate_relative_path, SurfaceConfig, SurfaceError, SurfaceRuntime,
    SURFACE_DESCRIPTOR_FILE,
};

pub use lightweight::{
    envelope_hash, lightweight_operation_digest, CallbackRule, DelegationParent,
    LightweightExecution, LightweightGateway, LightweightOutcome, OwnershipContext,
    SignedResourcePolicy, VerifiedRequest,
};

use a2a_adapter::{AdapterCapabilities, FenceMode};
use a2a_identity_policy::{execution_profile, ExecutionProfile};
use a2a_protocol::{DispatchState, EffectState, ErrorCode, RiskClass, SideEffect};

pub fn reject_stale_fence(dispatch: DispatchState) -> (EffectState, ErrorCode) {
    (
        EffectState::after_fence_rejection(dispatch),
        ErrorCode::RcptFencingTokenStale,
    )
}

pub fn automatic_commit_supported(
    risk: RiskClass,
    side_effect: SideEffect,
    capabilities: AdapterCapabilities,
) -> bool {
    execution_profile(risk, side_effect) == ExecutionProfile::Dangerous
        && capabilities.fence_mode == FenceMode::NativeConditionalWrite
        && capabilities.supports_authoritative_query
}
