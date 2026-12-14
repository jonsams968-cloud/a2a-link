#![forbid(unsafe_code)]

mod dangerous;
mod lightweight;
mod recovery;

pub use recovery::{
    commit_failure_outcome, counter_sign_receipt, reconcile_receipt, recover_commit_unknown,
    recover_missing_effect, unsigned_receipt_hash, OnlineRevocationOracle,
    PrecommitRevocationGuard, ReconciliationError, ReconciliationOutcome, RecoveryOutcome,
};

pub use dangerous::{CompensationExecution, DangerousExecution, DangerousRuntime};

pub use lightweight::{
    envelope_hash, lightweight_operation_digest, CallbackRule, DelegationParent,
    LightweightExecution, LightweightGateway, LightweightOutcome, OwnershipContext,
    SignedResourcePolicy,
};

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
