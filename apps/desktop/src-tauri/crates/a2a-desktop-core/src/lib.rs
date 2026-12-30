#![forbid(unsafe_code)]

pub mod client;
pub mod discovery;
pub mod node_manager;
pub mod security;
pub mod sse;

pub use client::{ControlClient, ControlError, HttpApiError};
pub use discovery::{
    default_state_dir, discover_local_control_api, ControlApiDiscovery, DiscoveredConnection,
};
pub use node_manager::{
    build_mcp_client_config, build_mcp_client_toml, default_identity_suggestions,
    inspect_bootstrap_state, is_node_initialized, resolve_sidecar_binaries,
    resolve_sidecar_binaries_in, sanitize_error_message, sanitize_identifier, validate_identifier,
    validate_relay_url, BootstrapStage, BootstrapStatus, ManagedNodeSupervisor, SecretPassphrase,
    SetupStartRequest, SidecarPaths, StartupMode,
};
pub use security::{validate_loopback_control_url, ControlToken, ValidatedControlUrl};
pub use sse::{SseEvent, SseParser};
