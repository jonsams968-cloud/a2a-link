#![forbid(unsafe_code)]

use a2a_protocol::SideEffect;
use async_trait::async_trait;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectQuery {
    Committed,
    NotCommitted,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterError(pub String);

#[async_trait]
pub trait DangerousAdapter: Send + Sync {
    fn capabilities(&self) -> AdapterCapabilities;
    async fn prepare(&self, effect_id: &str, fencing_token: u64) -> Result<(), AdapterError>;
    async fn commit(
        &self,
        effect_id: &str,
        idempotency_key: &str,
        fencing_token: u64,
        payload: &[u8],
    ) -> Result<String, AdapterError>;
    async fn query(&self, idempotency_key: &str) -> Result<EffectQuery, AdapterError>;
    async fn compensate(
        &self,
        effect_id: &str,
        idempotency_key: &str,
        fencing_token: u64,
    ) -> Result<String, AdapterError>;
}
