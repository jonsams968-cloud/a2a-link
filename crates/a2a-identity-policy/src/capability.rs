use crate::support::{require_interval, require_live, verify_record, Keyring};
use a2a_protocol::{
    CapabilityCard, CapabilityGrant, DecimalString, Envelope, ErrorCode, FenceMode, RiskClass,
};
use std::cmp::Ordering;
use std::collections::BTreeSet;

pub fn verify_capability_card(
    card: &CapabilityCard,
    expected_network: &str,
    now: &str,
) -> Result<(), ErrorCode> {
    if card.network_id != expected_network {
        return Err(ErrorCode::EnvNetworkMismatch);
    }
    if !card.endpoint.starts_with("https://") || card.provider_key_id != card.card_signature.key_id
    {
        return Err(ErrorCode::CapCardProviderMismatch);
    }
    require_interval(&card.lease.issued_at, &card.lease.expires_at)?;
    require_live(now, &card.lease.issued_at, &card.lease.expires_at)
        .map_err(|_| ErrorCode::CapCardLeaseExpired)?;
    Ok(())
}

pub fn verify_capability_card_signature(
    card: &CapabilityCard,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    verify_record(
        card,
        &card.card_signature,
        &["card_signature"],
        keyring
            .organization_key_for(&card.provider.org_id, &card.provider_key_id)
            .map_err(|_| ErrorCode::CapCardProviderMismatch)?,
    )
    .map_err(|_| ErrorCode::CapCardInvalidSignature)
}

pub fn validate_card_declaration(card: &CapabilityCard) -> Result<(), ErrorCode> {
    if card.risk_class != RiskClass::A
        && (card.fence_mode == FenceMode::None || !card.supports_authoritative_query)
    {
        return Err(ErrorCode::CapCardDeclarationMismatch);
    }
    if !card.supports_prepare && card.actions.contains(&a2a_protocol::Action::Prepare) {
        return Err(ErrorCode::CapCardDeclarationMismatch);
    }
    Ok(())
}

pub fn verify_grant(
    grant: &CapabilityGrant,
    expected_network: &str,
    constitution_hash: &str,
    now: &str,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    if grant.network_id != expected_network || grant.constitution_hash != constitution_hash {
        return Err(ErrorCode::EnvNetworkMismatch);
    }
    require_live(now, &grant.not_before, &grant.expires_at).map_err(|error| match error {
        ErrorCode::CapNotYetValid => ErrorCode::CapNotYetValid,
        _ => ErrorCode::CapExpired,
    })?;
    verify_record(
        grant,
        &grant.issuer_signature,
        &["issuer_signature"],
        keyring.organization_key_for(&grant.issuer.org_id, &grant.issuer_signature.key_id)?,
    )
    .map_err(|error| match error {
        ErrorCode::IdCrossOrgAuthorityDenied => ErrorCode::IdCrossOrgAuthorityDenied,
        _ => ErrorCode::CapInvalidSignature,
    })?;
    Ok(())
}

pub fn validate_delegation(
    parent: &CapabilityGrant,
    child: &CapabilityGrant,
) -> Result<(), ErrorCode> {
    if parent.constraints.max_delegation_depth == 0 || child.constraints.max_delegation_depth > 2 {
        return Err(ErrorCode::CapDelegationDepthExceeded);
    }
    if child.parent_capability_id.as_deref() != Some(parent.capability_id.as_str())
        || child.network_id != parent.network_id
        || child.constitution_hash != parent.constitution_hash
        || child.subject != parent.subject
        || child.resource != parent.resource
        || child.operation != parent.operation
    {
        return Err(ErrorCode::CapAttenuationViolation);
    }
    if risk_rank(child.risk_class) < risk_rank(parent.risk_class)
        || child.constraints.max_delegation_depth >= parent.constraints.max_delegation_depth
        || child.constraints.max_effect_count > parent.constraints.max_effect_count
        || decimal_cmp(&child.constraints.max_cost, &parent.constraints.max_cost)
            == Ordering::Greater
        || child.constraints.rate_limit.count > parent.constraints.rate_limit.count
        || child.constraints.rate_limit.window_seconds
            < parent.constraints.rate_limit.window_seconds
        || !child
            .constraints
            .regions
            .iter()
            .all(|region| parent.constraints.regions.contains(region))
        || child.constraints.data_scope != parent.constraints.data_scope
    {
        return Err(ErrorCode::CapAttenuationViolation);
    }
    let parent_not_before = crate::support::parse_time(&parent.not_before)?;
    let parent_expiry = crate::support::parse_time(&parent.expires_at)?;
    if crate::support::parse_time(&child.not_before)? < parent_not_before
        || crate::support::parse_time(&child.expires_at)? > parent_expiry
    {
        return Err(ErrorCode::CapAttenuationViolation);
    }
    Ok(())
}

pub fn validate_envelope_domain(
    envelope: &Envelope,
    expected_network: &str,
    expected_constitution: &str,
) -> Result<(), ErrorCode> {
    if envelope.network_id != expected_network
        || envelope.constitution_hash != expected_constitution
    {
        return Err(ErrorCode::EnvNetworkMismatch);
    }
    Ok(())
}

pub fn validate_causal_child(
    parent: &Envelope,
    child: &Envelope,
    parent_envelope_hash: &str,
) -> Result<(), ErrorCode> {
    if child.trace_id != parent.trace_id
        || child.causation_id.as_deref() != Some(parent.message_id.as_str())
        || child.parent_envelope_hash.as_deref() != Some(parent_envelope_hash)
        || child.network_id != parent.network_id
    {
        return Err(ErrorCode::EnvCausationChainInvalid);
    }
    Ok(())
}

pub fn detect_loop(
    visited: &BTreeSet<(String, String, String)>,
    next: &(String, String, String),
    explicitly_allowed: bool,
) -> Result<(), ErrorCode> {
    if visited.contains(next) && !explicitly_allowed {
        return Err(ErrorCode::EnvLoopDetected);
    }
    Ok(())
}

fn decimal_cmp(left: &DecimalString, right: &DecimalString) -> Ordering {
    left.cmp_value(right)
}

fn risk_rank(risk: RiskClass) -> u8 {
    match risk {
        RiskClass::A => 0,
        RiskClass::B => 1,
        RiskClass::C => 2,
    }
}
