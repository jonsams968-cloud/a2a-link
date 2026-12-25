//! Layer 1: Pure policy, protocol execution, and online revocation kernel.
//!
//! This layer depends only on protocol/crypto/policy/transport primitives and
//! `crate::support`; it never reaches into local state storage (`crate::storage`)
//! or surface executors (`crate::surfaces`).

pub mod dangerous;
pub mod lightweight;
pub mod recovery;
pub mod revocation;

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
