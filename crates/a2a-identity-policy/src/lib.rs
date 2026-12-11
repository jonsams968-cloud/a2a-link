#![forbid(unsafe_code)]

use a2a_protocol::{RiskClass, SideEffect};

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
