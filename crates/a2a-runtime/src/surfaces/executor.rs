//! Pluggable surface execution trait separating node request dispatch from
//! concrete execution backends (read-only data surface, local CLI agent
//! surface, and future v0.5 compute/GPU surfaces).

use crate::storage::trust::TrustCircle;
use a2a_protocol::{ErrorCode, StandardSurfaceKind, SurfaceMode};
use async_trait::async_trait;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    ReadOnlyData,
    LocalAgent,
    ControlledAgent,
    Transfer,
    StorageDrop,
    Compute,
    AsyncJobs,
    Custom(&'static str),
}

impl SurfaceKind {
    pub fn standard_kind(self) -> Option<StandardSurfaceKind> {
        match self {
            Self::ReadOnlyData => Some(StandardSurfaceKind::Data),
            Self::LocalAgent | Self::ControlledAgent => Some(StandardSurfaceKind::ControlledAgent),
            Self::Transfer => Some(StandardSurfaceKind::Transfer),
            Self::StorageDrop => Some(StandardSurfaceKind::StorageDrop),
            Self::Compute => Some(StandardSurfaceKind::Compute),
            Self::AsyncJobs | Self::Custom(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceCallerContext<'a> {
    pub org_id: &'a str,
    pub principal_id: &'a str,
    pub harness_id: &'a str,
    pub instance_id: &'a str,
    pub task_id: &'a str,
    pub trace_id: &'a str,
    pub circle: Option<TrustCircle>,
}

#[derive(Debug, Clone)]
pub struct SurfaceExecutionRequest<'a> {
    pub capability_id: &'a str,
    pub resource: &'a str,
    pub operation: &'a str,
    pub parameters: &'a Value,
    pub caller: Option<SurfaceCallerContext<'a>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceDescriptorSpec {
    pub mode: SurfaceMode,
    pub max_output_bytes: u64,
    pub timeout_ms: u64,
}

#[async_trait]
pub trait SurfaceExecutor: Send + Sync {
    /// Identify the surface kind for discovery, auditing, and extension hooks.
    fn kind(&self) -> SurfaceKind;

    /// Optional descriptor parameters published into `surface-descriptor.json`
    /// and `x-a2a-link.surface`.
    fn descriptor_spec(&self) -> Option<SurfaceDescriptorSpec> {
        None
    }

    /// Return `true` if this executor handles the incoming `resource.read`
    /// parameter payload.
    fn supports_request(&self, parameters: &Value) -> bool;

    /// For read-only data surfaces, return all mounted root aliases so ACL
    /// checks and multi-root `list "."` projections stay aligned with real roots.
    fn data_root_aliases(&self) -> Vec<String> {
        Vec::new()
    }

    /// For read-only data surfaces, resolve the canonical mounted root alias
    /// targeted by `parameters` (returns `None` for multi-root `list "."`).
    fn resolve_data_acl_target(&self, _parameters: &Value) -> Option<String> {
        None
    }

    /// Execute a validated A-class `resource.read` surface request and return
    /// the inner `data` JSON object.
    async fn execute_surface(
        &self,
        request: &SurfaceExecutionRequest<'_>,
    ) -> Result<Value, ErrorCode>;
}
