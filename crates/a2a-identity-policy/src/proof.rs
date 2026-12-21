use crate::support::{require_live, verify_record, Keyring};
use a2a_protocol::{
    scope_requires_attestation, ErrorCode, ProofAttestation, ProofGrade, ProofProvenance,
};

fn verify_statement_signature(
    provenance: &ProofProvenance,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    verify_record(
        provenance,
        &provenance.statement_signature,
        &["statement_signature", "attestation"],
        keyring.organization_key_for(
            &provenance.subject_org_id,
            &provenance.statement_signature.key_id,
        )?,
    )
}

fn verify_attestation(
    attestation: &ProofAttestation,
    provenance: &ProofProvenance,
    now: &str,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    if attestation.record_type != "ProofAttestation"
        || attestation.spec_version != a2a_protocol::PROOF_SPEC_VERSION
        || attestation.attestation_id.trim().is_empty()
        || attestation.attestation_id != provenance.attestation_ref.as_deref().unwrap_or("")
        || attestation.network_id != provenance.network_id
        || attestation.subject_org_id != provenance.subject_org_id
        || attestation.scope != provenance.scope
        || attestation.statement_hash != provenance.statement_hash
        || attestation.verified_by.trim().is_empty()
    {
        return Err(ErrorCode::PolicyDenied);
    }
    if attestation.verified_by == provenance.subject_org_id {
        // A subject organization cannot attest its own claim.
        return Err(ErrorCode::IdCrossOrgAuthorityDenied);
    }
    require_live(now, &attestation.issued_at, &attestation.expires_at)
        .map_err(|_| ErrorCode::PolicyDenied)?;
    let verifying_key = keyring
        .attestation_keys
        .get(&attestation.signature.key_id)
        .ok_or(ErrorCode::PolicyDenied)?;
    verify_record(
        attestation,
        &attestation.signature,
        &["signature"],
        verifying_key,
    )
}

/// Verify explicit proof provenance and enforce high-sensitivity scope policy.
///
/// Scopes prefixed with `attested:` or `high_sensitivity:` require a valid
/// third-party countersignature. A self-signed `claimed` declaration is valid
/// evidence for ordinary scopes, but fails closed for those scopes.
pub fn enforce_proof_provenance(
    scope: &str,
    provenance: Option<&ProofProvenance>,
    network_id: &str,
    subject_org_id: &str,
    statement_hash: &str,
    now: &str,
    keyring: &Keyring,
) -> Result<ProofGrade, ErrorCode> {
    let requires_attestation = scope_requires_attestation(scope);
    let provenance = match provenance {
        Some(provenance) => provenance,
        None if requires_attestation => return Err(ErrorCode::PolicyDenied),
        None => return Ok(ProofGrade::Claimed),
    };
    if provenance.network_id != network_id
        || provenance.subject_org_id != subject_org_id
        || provenance.scope != scope
        || provenance.statement_hash != statement_hash
    {
        return Err(ErrorCode::PolicyDenied);
    }
    require_live(now, &provenance.issued_at, &provenance.expires_at)
        .map_err(|_| ErrorCode::PolicyDenied)?;
    verify_statement_signature(provenance, keyring)?;
    match provenance.grade {
        ProofGrade::Claimed => {
            if provenance.attestation_ref.is_some() || provenance.attestation.is_some() {
                return Err(ErrorCode::PolicyDenied);
            }
            if requires_attestation {
                return Err(ErrorCode::PolicyDenied);
            }
            Ok(ProofGrade::Claimed)
        }
        ProofGrade::Attested => {
            if provenance
                .attestation_ref
                .as_deref()
                .is_none_or(str::is_empty)
            {
                return Err(ErrorCode::PolicyDenied);
            }
            let attestation = provenance
                .attestation
                .as_ref()
                .ok_or(ErrorCode::PolicyDenied)?;
            verify_attestation(attestation, provenance, now, keyring)?;
            Ok(ProofGrade::Attested)
        }
    }
}
