#![forbid(unsafe_code)]

mod error;
mod json;
mod records;
mod state;
mod types;

pub use error::{ErrorCode, RetryClass, StructuredError};
pub use json::{parse_strict_ijson, StrictJsonError};
pub use records::*;
pub use state::{DispatchState, EffectState, ReconciliationState, TaskState};
pub use types::{
    validate_ijson, Action, CompensationKind, CompensationPlan, DecimalString,
    DigestValidationError, EndpointRef, IdentityChain, NormalizedConstraints, OperationDigestInput,
    RateLimit, RiskClass, SideEffect, DIGEST_DOMAIN, SPEC_PACKAGE_VERSION,
    SUPPORTED_NORMALIZATION_VERSIONS,
};
