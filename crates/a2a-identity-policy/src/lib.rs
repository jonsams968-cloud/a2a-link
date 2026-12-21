#![forbid(unsafe_code)]

mod capability;
mod identity;
mod policy;
mod proof;
mod support;
mod surface;

use a2a_protocol::{RiskClass, SideEffect};
pub use capability::*;
pub use identity::*;
pub use policy::{
    evaluate_policy, evaluate_policy_with_preauth, validate_bounded_preauth,
    BoundedPreAuthValidation, PolicyEvaluation, PreAuthorizationContext,
    PreAuthorizedPolicyOutcome, RevocationChallenge,
};
pub use proof::enforce_proof_provenance;
pub use support::{
    public_key_bytes, signature_value, verify_record, verifying_key, verifying_key_from_bytes,
    Keyring,
};
pub use surface::{sign_surface_descriptor, verify_surface_descriptor};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionProfile {
    Lightweight,
    Dangerous,
}

pub fn execution_profile(risk: RiskClass, side_effect: SideEffect) -> ExecutionProfile {
    match (risk, side_effect) {
        (RiskClass::A, SideEffect::None | SideEffect::Reversible) => ExecutionProfile::Lightweight,
        _ => ExecutionProfile::Dangerous,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_stays_lightweight() {
        assert_eq!(
            execution_profile(RiskClass::A, SideEffect::None),
            ExecutionProfile::Lightweight
        );
        assert_eq!(
            execution_profile(RiskClass::A, SideEffect::Irreversible),
            ExecutionProfile::Dangerous
        );
        assert_eq!(
            execution_profile(RiskClass::C, SideEffect::None),
            ExecutionProfile::Dangerous
        );
    }
}
