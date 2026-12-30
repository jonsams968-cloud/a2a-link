#![forbid(unsafe_code)]

mod agent_card;
mod attestation;
mod error;
mod json;
mod records;
mod state;
mod surface;
mod types;

pub use agent_card::{
    A2aAgentCapabilities, A2aAgentCard, A2aAgentSkill, A2aAgentSurfaceExtension,
    A2aComputeJobDiscovery, A2aComputeParamDiscovery, A2aComputeSurfaceExtension, A2aLinkExtension,
    A2aSurfaceExtension, DISCOVERY_ONLY_NOTICE,
};
pub use attestation::{
    scope_requires_attestation, ProofAttestation, ProofGrade, ProofProvenance,
    ATTESTED_SCOPE_PREFIX, HIGH_SENSITIVITY_SCOPE_PREFIX, PROOF_SPEC_VERSION,
};
pub use error::{ErrorCode, RetryClass, StructuredError};
pub use json::{parse_strict_ijson, StrictJsonError};
pub use records::*;
pub use state::{DispatchState, EffectState, ReconciliationState, TaskState};
pub use surface::{
    StandardSurfaceKind, SurfaceDescriptor, SurfaceDescriptorV2, SurfaceMode,
    DEFAULT_SURFACE_MAX_OUTPUT_BYTES, DEFAULT_SURFACE_TIMEOUT_MS, SURFACE_SPEC_VERSION,
    SURFACE_SPEC_VERSION_V2,
};
pub use types::{
    validate_ijson, Action, CompensationKind, CompensationPlan, DecimalString,
    DigestValidationError, EndpointRef, IdentityChain, NormalizedConstraints, OperationDigestInput,
    RateLimit, RiskClass, SideEffect, DIGEST_DOMAIN, SPEC_PACKAGE_VERSION,
    SUPPORTED_NORMALIZATION_VERSIONS,
};
