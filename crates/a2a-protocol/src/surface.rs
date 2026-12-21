use crate::{CapabilityCard, ErrorCode, Signature};
use serde::{Deserialize, Serialize};

pub const SURFACE_SPEC_VERSION: &str = "a2a-surface/v0.1";
pub const DEFAULT_SURFACE_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const DEFAULT_SURFACE_TIMEOUT_MS: u64 = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceMode {
    ReadOnlyData,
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
