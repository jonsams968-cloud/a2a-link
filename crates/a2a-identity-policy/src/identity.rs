use crate::support::{
    parse_time, require_interval, require_live, statement_hash, verify_record, verifying_key,
    Keyring,
};
use a2a_protocol::{
    ErrorCode, HarnessRecord, InstanceLease, KeyRotation, KeyStatus, OwnerSignerType,
    PrincipalRecord, RevocationProof, RevocationRecord, RotationReason, SubjectStatus,
};
use std::collections::{BTreeMap, BTreeSet};

pub fn verify_ownership_chain(
    principal: &PrincipalRecord,
    harness: &HarnessRecord,
    lease: &InstanceLease,
    keyring: &Keyring,
    now: &str,
) -> Result<(), ErrorCode> {
    if principal.principal_type != "human" {
        return Err(ErrorCode::IdPrincipalNotHuman);
    }
    if principal.status != SubjectStatus::Active {
        return Err(ErrorCode::IdSubjectRevoked);
    }
    if principal.org_id != harness.org_id
        || principal.principal_id != harness.owner_principal_id
        || principal.org_attestation.key_id.is_empty()
    {
        return Err(ErrorCode::IdOwnershipChainInvalid);
    }
    verify_record(
        principal,
        &principal.org_attestation,
        &["org_attestation"],
        keyring.organization_key_for(&principal.org_id, &principal.org_attestation.key_id)?,
    )?;

    if harness.key_epoch == 0 || lease.harness_id != harness.harness_id || lease.lease_epoch == 0 {
        return Err(ErrorCode::IdOwnershipChainInvalid);
    }
    require_interval(&lease.issued_at, &lease.expires_at)
        .map_err(|_| ErrorCode::IdInstanceLeaseExpired)?;
    require_live(now, &lease.issued_at, &lease.expires_at)
        .map_err(|_| ErrorCode::IdInstanceLeaseExpired)?;

    let computed_hash = statement_hash(harness, &["owner_attestation", "record_signature"])?;
    if computed_hash != harness.owner_attestation.statement_hash {
        return Err(ErrorCode::IdOwnershipChainInvalid);
    }
    let attestation_key = match harness.owner_attestation.signer_type {
        OwnerSignerType::OrganizationIdentityBroker => {
            match (
                harness.owner_attestation.oidc_issuer.as_ref(),
                harness.owner_attestation.oidc_subject.as_ref(),
            ) {
                (Some(issuer), Some(subject))
                    if issuer == &principal.authn.issuer && subject == &principal.authn.subject => {
                }
                _ => return Err(ErrorCode::IdOwnershipChainInvalid),
            }
            keyring
                .organization_key_for(&harness.org_id, &harness.owner_attestation.signature.key_id)
                .map_err(|_| ErrorCode::IdOwnershipChainInvalid)?
        }
        OwnerSignerType::Human => {
            if harness.owner_attestation.signer_id != harness.owner_principal_id {
                return Err(ErrorCode::IdOwnershipChainInvalid);
            }
            keyring
                .human_keys
                .get(&harness.owner_attestation.signer_id)
                .ok_or(ErrorCode::IdOwnershipChainInvalid)?
        }
    };
    verify_record(
        &harness.owner_attestation,
        &harness.owner_attestation.signature,
        &["signature"],
        attestation_key,
    )
    .map_err(|_| ErrorCode::IdOwnershipChainInvalid)?;

    let signing_key = harness
        .signing_keys
        .iter()
        .find(|key| key.key_id == lease.harness_signature.key_id && key.status == KeyStatus::Active)
        .ok_or(ErrorCode::IdKeyRevoked)?;
    verify_record(
        lease,
        &lease.harness_signature,
        &["harness_signature"],
        &verifying_key(signing_key)?,
    )?;
    Ok(())
}

pub fn validate_key_rotation(
    previous: &HarnessRecord,
    rotation: &KeyRotation,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    if rotation.harness_id != previous.harness_id || rotation.new_epoch != previous.key_epoch + 1 {
        return Err(ErrorCode::IdRotationInvalid);
    }
    if parse_time(&rotation.valid_from)? < parse_time(&previous.valid_from)? {
        return Err(ErrorCode::IdRotationInvalid);
    }
    verify_record(
        rotation,
        &rotation.new_key_signature,
        &[
            "old_key_signature",
            "new_key_signature",
            "recovery_attestations",
        ],
        &verifying_key(&rotation.new_key)?,
    )?;

    match rotation.reason {
        RotationReason::Routine | RotationReason::SuspectedCompromise => {
            let old_key = previous
                .signing_keys
                .iter()
                .find(|key| key.key_id == rotation.old_key_id && key.status != KeyStatus::Revoked)
                .ok_or(ErrorCode::IdKeyRevoked)?;
            let signature = rotation
                .old_key_signature
                .as_ref()
                .ok_or(ErrorCode::IdRotationInvalid)?;
            verify_record(
                rotation,
                signature,
                &[
                    "old_key_signature",
                    "new_key_signature",
                    "recovery_attestations",
                ],
                &verifying_key(old_key)?,
            )?;
        }
        RotationReason::Recovery => {
            let mut signer_ids = BTreeSet::new();
            for signature in &rotation.recovery_attestations {
                if !signer_ids.insert(signature.key_id.clone()) {
                    return Err(ErrorCode::IdRecoveryQuorumMissing);
                }
                verify_record(
                    rotation,
                    signature,
                    &[
                        "old_key_signature",
                        "new_key_signature",
                        "recovery_attestations",
                    ],
                    keyring.organization_key_for(&previous.org_id, &signature.key_id)?,
                )?;
            }
            if signer_ids.len() < 2 {
                return Err(ErrorCode::IdRecoveryQuorumMissing);
            }
        }
    }
    Ok(())
}

pub fn accept_revocation(
    record: &RevocationRecord,
    current_epoch: &mut u64,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    if record.evidence_hashes.is_empty() {
        return Err(ErrorCode::GovInspectionEvidenceInvalid);
    }
    if record.signatures.is_empty() {
        return Err(ErrorCode::EnvInvalidSignature);
    }
    for signature in &record.signatures {
        verify_record(
            record,
            signature,
            &["signatures"],
            keyring.organization_key_for(&record.issuer_org_id, &signature.key_id)?,
        )?;
    }
    if record.revocation_epoch <= *current_epoch {
        return Err(ErrorCode::IdRevocationEpochConflict);
    }
    *current_epoch = record.revocation_epoch;
    Ok(())
}

pub fn verify_revocation_proof(
    proof: &RevocationProof,
    network_id: &str,
    now: &str,
    expected_challenge: &str,
    expected_subject_id: &str,
    expected_subject_type: a2a_protocol::RevocationSubjectType,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    if proof.network_id != network_id {
        return Err(ErrorCode::EnvNetworkMismatch);
    }
    if expected_challenge.is_empty()
        || proof.nonce != expected_challenge
        || proof.subject_id != expected_subject_id
        || proof.subject_type != expected_subject_type
    {
        return Err(ErrorCode::IdRevocationStateStale);
    }
    require_live(now, &proof.as_of, &proof.expires_at)
        .map_err(|_| ErrorCode::IdRevocationStateStale)?;
    verify_record(
        proof,
        &proof.signature,
        &["signature"],
        keyring.organization_key_for(&proof.issuer_org_id, &proof.signature.key_id)?,
    )?;
    Ok(())
}

pub fn register_permanent_id(seen: &mut BTreeMap<String, ()>, id: &str) -> Result<(), ErrorCode> {
    if seen.insert(id.into(), ()).is_some() {
        return Err(ErrorCode::IdReuseForbidden);
    }
    Ok(())
}
