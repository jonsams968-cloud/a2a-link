use crate::{CapabilityCard, ErrorCode, Signature};
use serde::{Deserialize, Serialize};

pub const SURFACE_SPEC_VERSION: &str = "a2a-surface/v0.1";
pub const SURFACE_SPEC_VERSION_V2: &str = "a2a-surface/v0.2";
pub const DEFAULT_SURFACE_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_SURFACE_TIMEOUT_MS: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StandardSurfaceKind {
    Data,
    ControlledAgent,
    Transfer,
    StorageDrop,
    Compute,
}

impl StandardSurfaceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::ControlledAgent => "controlled_agent",
            Self::Transfer => "transfer",
            Self::StorageDrop => "storage_drop",
            Self::Compute => "compute",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "data" => Some(Self::Data),
            "controlled_agent" => Some(Self::ControlledAgent),
            "transfer" => Some(Self::Transfer),
            "storage_drop" => Some(Self::StorageDrop),
            "compute" => Some(Self::Compute),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceMode {
    ReadOnlyData,
}

/// Unified v0.2 discovery descriptor for all five standard A2A-Link surfaces.
/// Backward-compatible alongside v0.1 [`SurfaceDescriptor`]; discovery metadata
/// only and never an execution grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceDescriptorV2 {
    pub spec_version: String,
    pub record_type: String,
    pub descriptor_id: String,
    pub network_id: String,
    pub org_id: String,
    pub resource: String,
    pub surface_kind: StandardSurfaceKind,
    pub surface_id: String,
    pub public_discoverable: bool,
    pub async_supported: bool,
    pub max_bytes: u64,
    pub timeout_ms: u64,
    pub max_concurrent: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: Signature,
}

impl SurfaceDescriptorV2 {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        let valid_id = |s: &str| {
            !s.is_empty()
                && s.len() <= 256
                && s.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
                })
        };
        let valid_resource = self.resource.strip_prefix("a2a://").is_some_and(|rest| {
            !rest.is_empty() && !rest.contains('*') && !rest.chars().any(char::is_whitespace)
        });
        if self.spec_version != SURFACE_SPEC_VERSION_V2
            || self.record_type != "SurfaceDescriptor"
            || !valid_id(&self.descriptor_id)
            || !valid_id(&self.surface_id)
            || self.network_id.trim().is_empty()
            || self.org_id.trim().is_empty()
            || !valid_resource
            || self.max_bytes == 0
            || self.max_bytes > 10 * 1024 * 1024 * 1024
            || self.timeout_ms == 0
            || self.timeout_ms > 3_600_000
            || self.max_concurrent == 0
            || self.max_concurrent > 64
            || self.issued_at.trim().is_empty()
            || self.expires_at.trim().is_empty()
        {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        Ok(())
    }
}

/// Minimal, standalone extension descriptor for a harness surface.
///
/// It links to `CapabilityCard` / `A2A Agent Card` discovery views through the
/// shared join key `(network_id, org_id, resource)` and never authorizes an
/// operation by itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceDescriptor {
    pub spec_version: String,
    pub record_type: String,
    pub descriptor_id: String,
    pub network_id: String,
    pub org_id: String,
    pub resource: String,
    pub mode: SurfaceMode,
    pub max_output_bytes: u64,
    pub timeout_ms: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: Signature,
}

impl SurfaceDescriptor {
    pub fn validate(&self) -> Result<(), ErrorCode> {
        let valid_descriptor_id = !self.descriptor_id.is_empty()
            && self.descriptor_id.len() <= 256
            && self.descriptor_id.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
            });
        let valid_resource = self.resource.strip_prefix("a2a://").is_some_and(|rest| {
            !rest.is_empty() && !rest.contains('*') && !rest.chars().any(char::is_whitespace)
        });
        if self.spec_version != SURFACE_SPEC_VERSION
            || self.record_type != "SurfaceDescriptor"
            || !valid_descriptor_id
            || self.network_id.trim().is_empty()
            || self.org_id.trim().is_empty()
            || !valid_resource
            || self.max_output_bytes == 0
            || self.max_output_bytes > 4 * 1024 * 1024
            || self.timeout_ms == 0
            || self.timeout_ms > 60_000
            || self.issued_at.trim().is_empty()
            || self.expires_at.trim().is_empty()
        {
            return Err(ErrorCode::EnvPayloadInvalid);
        }
        Ok(())
    }

    pub fn matches_card(&self, card: &CapabilityCard) -> bool {
        self.network_id == card.network_id
            && self.org_id == card.provider.org_id
            && self.resource == card.resource
    }

    pub fn matches_join_key(&self, network_id: &str, org_id: &str, resource: &str) -> bool {
        self.network_id == network_id && self.org_id == org_id && self.resource == resource
    }
}
