#![forbid(unsafe_code)]

pub mod client;
pub mod discovery;
pub mod security;
pub mod sse;

pub use client::{ControlClient, ControlError, HttpApiError};
pub use discovery::{
    default_state_dir, discover_local_control_api, ControlApiDiscovery, DiscoveredConnection,
};
pub use security::{validate_loopback_control_url, ControlToken, ValidatedControlUrl};
pub use sse::{SseEvent, SseParser};
