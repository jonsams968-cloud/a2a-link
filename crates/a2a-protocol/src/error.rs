use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetryClass {
    R,
    N,
    C,
}

impl fmt::Display for RetryClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

macro_rules! define_error_codes {
    ($( $variant:ident => ($code:literal, $retry:ident) ),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum ErrorCode { $($variant),+ }

        impl ErrorCode {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $code),+ }
            }

            pub const fn retry_class(self) -> RetryClass {
                match self { $(Self::$variant => RetryClass::$retry),+ }
            }

            pub const fn retryable(self) -> bool {
                matches!(self.retry_class(), RetryClass::R)
            }

            pub fn from_code(code: &str) -> Option<Self> {
                match code { $($code => Some(Self::$variant),)+ _ => None }
            }
        }

        impl fmt::Display for ErrorCode {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(self.as_str()) }
        }

        impl Serialize for ErrorCode {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where S: Serializer {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for ErrorCode {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where D: Deserializer<'de> {
                let code = String::deserialize(deserializer)?;
                Self::from_code(&code).ok_or_else(|| serde::de::Error::custom("unknown A2A error code"))
            }
        }
    };
}

define_error_codes! {
    EnvUnsupportedVersion => ("ENV_UNSUPPORTED_VERSION", C),
    EnvNetworkMismatch => ("ENV_NETWORK_MISMATCH", N),
    EnvInvalidSignature => ("ENV_INVALID_SIGNATURE", N),
    EnvReplayDetected => ("ENV_REPLAY_DETECTED", N),
    EnvIdempotencyConflict => ("ENV_IDEMPOTENCY_CONFLICT", N),
    EnvExpired => ("ENV_EXPIRED", C),
    EnvHopLimitExceeded => ("ENV_HOP_LIMIT_EXCEEDED", N),
    EnvDeadlineExceeded => ("ENV_DEADLINE_EXCEEDED", N),
    EnvPayloadInvalid => ("ENV_PAYLOAD_INVALID", N),
    EnvPayloadTooLarge => ("ENV_PAYLOAD_TOO_LARGE", N),
    EnvRateLimited => ("ENV_RATE_LIMITED", R),
    EnvLoopDetected => ("ENV_LOOP_DETECTED", N),
    EnvCausationChainInvalid => ("ENV_CAUSATION_CHAIN_INVALID", N),

    IdUnknownPrincipal => ("ID_UNKNOWN_PRINCIPAL", N),
    IdPrincipalNotHuman => ("ID_PRINCIPAL_NOT_HUMAN", N),
    IdOwnershipChainInvalid => ("ID_OWNERSHIP_CHAIN_INVALID", N),
    IdInstanceLeaseExpired => ("ID_INSTANCE_LEASE_EXPIRED", C),
    IdKeyRevoked => ("ID_KEY_REVOKED", N),
    IdKeyEpochStale => ("ID_KEY_EPOCH_STALE", R),
    IdRotationInvalid => ("ID_ROTATION_INVALID", N),
    IdRecoveryQuorumMissing => ("ID_RECOVERY_QUORUM_MISSING", N),
    IdSubjectRevoked => ("ID_SUBJECT_REVOKED", N),
    IdRevocationEpochConflict => ("ID_REVOCATION_EPOCH_CONFLICT", R),
    IdCrossOrgAuthorityDenied => ("ID_CROSS_ORG_AUTHORITY_DENIED", N),
    IdRevocationStateStale => ("ID_REVOCATION_STATE_STALE", R),
    IdReuseForbidden => ("ID_REUSE_FORBIDDEN", N),

    CapNotFound => ("CAP_NOT_FOUND", N),
    CapInvalidSignature => ("CAP_INVALID_SIGNATURE", N),
    CapAudienceMismatch => ("CAP_AUDIENCE_MISMATCH", N),
    CapSubjectMismatch => ("CAP_SUBJECT_MISMATCH", N),
    CapExpired => ("CAP_EXPIRED", C),
    CapNotYetValid => ("CAP_NOT_YET_VALID", N),
    CapResourceDenied => ("CAP_RESOURCE_DENIED", N),
    CapActionDenied => ("CAP_ACTION_DENIED", N),
    CapAttenuationViolation => ("CAP_ATTENUATION_VIOLATION", N),
    CapDelegationDepthExceeded => ("CAP_DELEGATION_DEPTH_EXCEEDED", N),
    CapBudgetExceeded => ("CAP_BUDGET_EXCEEDED", N),
    CapApprovalMismatch => ("CAP_APPROVAL_MISMATCH", N),
    CapOperationDigestMismatch => ("CAP_OPERATION_DIGEST_MISMATCH", N),
    CapRevocationEpochStale => ("CAP_REVOCATION_EPOCH_STALE", C),
    CapAlreadyConsumed => ("CAP_ALREADY_CONSUMED", N),
    CapRevoked => ("CAP_REVOKED", N),
    CapCardLeaseExpired => ("CAP_CARD_LEASE_EXPIRED", R),
    CapCardInvalidSignature => ("CAP_CARD_INVALID_SIGNATURE", N),
    CapCardProviderMismatch => ("CAP_CARD_PROVIDER_MISMATCH", N),
    CapCardDeclarationMismatch => ("CAP_CARD_DECLARATION_MISMATCH", N),

    PolicyDigestInputInvalid => ("POLICY_DIGEST_INPUT_INVALID", N),
    PolicyDenied => ("POLICY_DENIED", N),
    PolicyNotFound => ("POLICY_NOT_FOUND", R),
    PolicyVersionStale => ("POLICY_VERSION_STALE", R),
    PolicyRollbackInvalid => ("POLICY_ROLLBACK_INVALID", N),
    PolicyRiskEscalationDenied => ("POLICY_RISK_ESCALATION_DENIED", N),
    PolicyTraceBudgetExceeded => ("POLICY_TRACE_BUDGET_EXCEEDED", N),
    PolicyTraceCheckpointStale => ("POLICY_TRACE_CHECKPOINT_STALE", R),
    ApprovalRequired => ("APPROVAL_REQUIRED", C),
    ApprovalHumanRequired => ("APPROVAL_HUMAN_REQUIRED", N),
    ApprovalMfaRequired => ("APPROVAL_MFA_REQUIRED", C),
    ApprovalDualControlRequired => ("APPROVAL_DUAL_CONTROL_REQUIRED", C),
    ApprovalDigestMismatch => ("APPROVAL_DIGEST_MISMATCH", N),
    ApprovalExpired => ("APPROVAL_EXPIRED", C),
    ApprovalAlreadyConsumed => ("APPROVAL_ALREADY_CONSUMED", N),
    ApprovalRevoked => ("APPROVAL_REVOKED", N),
    ApprovalToctouDetected => ("APPROVAL_TOCTOU_DETECTED", C),
    CompensationPlanRequired => ("COMPENSATION_PLAN_REQUIRED", N),
    CompensationIrreversibleUnacknowledged => ("COMPENSATION_IRREVERSIBLE_UNACKNOWLEDGED", N),

    RcptTaskNotFound => ("RCPT_TASK_NOT_FOUND", N),
    RcptSequenceConflict => ("RCPT_SEQUENCE_CONFLICT", R),
    RcptChainHashMismatch => ("RCPT_CHAIN_HASH_MISMATCH", N),
    RcptInvalidSignature => ("RCPT_INVALID_SIGNATURE", N),
    RcptInvalidStateTransition => ("RCPT_INVALID_STATE_TRANSITION", N),
    RcptEffectUnknown => ("RCPT_EFFECT_UNKNOWN", R),
    RcptDuplicateEffect => ("RCPT_DUPLICATE_EFFECT", N),
    RcptFencingTokenStale => ("RCPT_FENCING_TOKEN_STALE", C),
    RcptCompensationFailed => ("RCPT_COMPENSATION_FAILED", C),
    RcptManualInterventionRequired => ("RCPT_MANUAL_INTERVENTION_REQUIRED", C),
    AuditWriteFailed => ("AUDIT_WRITE_FAILED", R),
    AuditRetentionViolation => ("AUDIT_RETENTION_VIOLATION", N),

    GovConstitutionMismatch => ("GOV_CONSTITUTION_MISMATCH", N),
    GovTrustBundleStale => ("GOV_TRUST_BUNDLE_STALE", R),
    GovTrustThresholdMissing => ("GOV_TRUST_THRESHOLD_MISSING", N),
    GovProposalBaseStale => ("GOV_PROPOSAL_BASE_STALE", C),
    GovVotingClosed => ("GOV_VOTING_CLOSED", N),
    GovVoterIneligible => ("GOV_VOTER_INELIGIBLE", N),
    GovDuplicateBallot => ("GOV_DUPLICATE_BALLOT", N),
    GovQuorumNotMet => ("GOV_QUORUM_NOT_MET", N),
    GovSafetyFloorViolation => ("GOV_SAFETY_FLOOR_VIOLATION", N),
    GovEmergencyScopeDenied => ("GOV_EMERGENCY_SCOPE_DENIED", N),
    GovEmergencyExpired => ("GOV_EMERGENCY_EXPIRED", N),
    GovForkReplayDetected => ("GOV_FORK_REPLAY_DETECTED", N),
    GovAppealNotFound => ("GOV_APPEAL_NOT_FOUND", N),
    GovInspectionWriteDenied => ("GOV_INSPECTION_WRITE_DENIED", N),
    GovInspectionEvidenceInvalid => ("GOV_INSPECTION_EVIDENCE_INVALID", N),
    GovMainNetworkConsensusMissing => ("GOV_MAIN_NETWORK_CONSENSUS_MISSING", N),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructuredError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub retry_class: RetryClass,
    pub retry_after_seconds: u32,
    pub trace_id: String,
    pub details: Value,
}

impl StructuredError {
    pub fn new(code: ErrorCode, trace_id: impl Into<String>) -> Self {
        Self {
            code,
            message: code.as_str().into(),
            retryable: code.retryable(),
            retry_class: code.retry_class(),
            retry_after_seconds: 0,
            trace_id: trace_id.into(),
            details: Value::Object(Default::default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_complete_and_round_trips() {
        assert_eq!(ErrorCode::ALL.len(), 93);
        for code in ErrorCode::ALL {
            assert_eq!(ErrorCode::from_code(code.as_str()), Some(*code));
            assert_eq!(code.retryable(), code.retry_class() == RetryClass::R);
            let json = serde_json::to_string(code).unwrap();
            assert_eq!(serde_json::from_str::<ErrorCode>(&json).unwrap(), *code);
        }
        assert_eq!(
            ErrorCode::EnvUnsupportedVersion.retry_class(),
            RetryClass::C
        );
    }
}
