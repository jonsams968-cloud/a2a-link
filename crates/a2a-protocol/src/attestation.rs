use crate::Signature;
use serde::{Deserialize, Serialize};

pub const PROOF_SPEC_VERSION: &str = "a2a-proof/v0.1";
pub const ATTESTED_SCOPE_PREFIX: &str = "attested:";
pub const HIGH_SENSITIVITY_SCOPE_PREFIX: &str = "high_sensitivity:";

/// Explicit provenance grade for evidence attached to an operation.
///
/// `Claimed` is only a self-signed declaration by the subject organization.
/// `Attested` additionally carries an external/third-party countersignature (`ProofAttestation`)
/// referenced by `attestation_ref`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofGrade {
    Claimed,
    Attested,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofAttestation {
    pub record_type: String,
    pub spec_version: String,
    pub attestation_id: String,
    pub network_id: String,
    pub subject_org_id: String,
    pub scope: String,
    pub statement_hash: String,
    pub verified_by: String,
    pub issued_at: String,
    pub expires_at: String,
    pub signature: Signature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofProvenance {
    pub grade: ProofGrade,
    pub network_id: String,
    pub subject_org_id: String,
    pub scope: String,
    pub statement_hash: String,
    pub issued_at: String,
    pub expires_at: String,
    pub attestation_ref: Option<String>,
    pub attestation: Option<ProofAttestation>,
    pub statement_signature: Signature,
}

pub fn scope_requires_attestation(scope: &str) -> bool {
    scope.starts_with(ATTESTED_SCOPE_PREFIX) || scope.starts_with(HIGH_SENSITIVITY_SCOPE_PREFIX)
}
