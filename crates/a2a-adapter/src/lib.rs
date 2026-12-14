#![forbid(unsafe_code)]

use a2a_protocol::{EffectSnapshot, EffectState, ErrorCode, SideEffect};
use async_trait::async_trait;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceMode {
    NativeConditionalWrite,
    ExclusiveGateway,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterCapabilities {
    pub fence_mode: FenceMode,
    pub supports_authoritative_query: bool,
    pub supports_prepare: bool,
    pub supports_compensation: bool,
    pub side_effect: SideEffect,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectQuery {
    Committed(EffectSnapshot),
    NotCommitted,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterError {
    pub code: ErrorCode,
    pub message: String,
}

impl AdapterError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for AdapterError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareRequest {
    pub resource_org_id: String,
    pub task_id: String,
    pub effect_id: String,
    pub effect_idempotency_key: String,
    pub capability_id: String,
    pub approval_ids: Vec<String>,
    pub fencing_token: u64,
    pub payload: Vec<u8>,
    pub occurred_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRequest {
    pub resource_org_id: String,
    pub effect_id: String,
    pub effect_idempotency_key: String,
    pub fencing_token: u64,
    pub occurred_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompensateRequest {
    pub resource_org_id: String,
    pub task_id: String,
    pub effect_id: String,
    pub effect_idempotency_key: String,
    pub compensation_of_effect_id: String,
    pub fencing_token: u64,
    pub payload: Vec<u8>,
    pub occurred_at: String,
}

#[async_trait]
pub trait DangerousAdapter: Send + Sync {
    fn capabilities(&self) -> AdapterCapabilities;

    fn fence_mode(&self) -> FenceMode {
        self.capabilities().fence_mode
    }

    fn supports_authoritative_query(&self) -> bool {
        self.capabilities().supports_authoritative_query
    }

    async fn prepare(&self, request: &PrepareRequest) -> Result<EffectSnapshot, AdapterError>;
    async fn commit(&self, request: &CommitRequest) -> Result<EffectSnapshot, AdapterError>;
    async fn query_effect(
        &self,
        resource_org_id: &str,
        effect_idempotency_key: &str,
    ) -> Result<EffectQuery, AdapterError>;
    async fn compensate(&self, request: &CompensateRequest)
        -> Result<EffectSnapshot, AdapterError>;
    async fn advance_fence(&self, resource_org_id: &str) -> Result<u64, AdapterError>;
}

pub fn effect_after_commit_failure(snapshot: &EffectSnapshot, error: ErrorCode) -> EffectSnapshot {
    let mut recovered = snapshot.clone();
    match snapshot.dispatch_state {
        a2a_protocol::DispatchState::NotDispatched => {
            recovered.state = EffectState::NotCommitted;
        }
        a2a_protocol::DispatchState::Dispatched | a2a_protocol::DispatchState::Unknown => {
            recovered.state = EffectState::CommitUnknown;
            if error == ErrorCode::RcptFencingTokenStale {
                recovered.dispatch_state = a2a_protocol::DispatchState::Unknown;
            }
        }
    }
    recovered
}

pub fn ensure_automatic_commit_supported(
    capabilities: AdapterCapabilities,
) -> Result<(), AdapterError> {
    if capabilities.fence_mode == FenceMode::None || !capabilities.supports_authoritative_query {
        return Err(AdapterError::new(
            ErrorCode::RcptManualInterventionRequired,
            "automatic dangerous commit requires native fencing and authoritative query",
        ));
    }
    Ok(())
}
