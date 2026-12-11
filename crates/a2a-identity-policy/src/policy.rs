use crate::capability::verify_grant;
use crate::identity::verify_revocation_proof;
use crate::support::{require_live, signature_value, value_without_fields, verify_record, Keyring};
use a2a_crypto::{operation_digest, sign_jcs};
use a2a_protocol::{
    ApprovalDecision, ApprovalRecord, CheckpointState, Decision, DecisionKind, DecisionRequest,
    ErrorCode, ImpactCheckpoint, OperationDigestInput, RevocationSubjectType, RiskClass,
    SideEffect, Signature, SubjectStatus, Usage,
};
use ed25519_dalek::SigningKey;
use std::collections::BTreeSet;

pub struct PolicyEvaluation<'a> {
    pub request: &'a DecisionRequest,
    pub digest_input: &'a OperationDigestInput,
    pub grant: &'a a2a_protocol::CapabilityGrant,
    pub approvals: &'a [ApprovalRecord],
    pub expected_revocation_challenge: &'a str,
    pub resource_policy_hash: String,
    pub decided_at: String,
}

pub fn evaluate_policy(
    evaluation: PolicyEvaluation<'_>,
    now: &str,
    keyring: &Keyring,
    resource_signing_key: &SigningKey,
    resource_key_id: &str,
) -> Result<Decision, ErrorCode> {
    let PolicyEvaluation {
        request,
        digest_input,
        grant,
        approvals,
        expected_revocation_challenge,
        resource_policy_hash,
        decided_at,
    } = evaluation;
    if request.parameters != digest_input.parameters
        || request.operation != digest_input.operation
        || request.resource != digest_input.resource
        || request.task_id != digest_input.task_id
        || request.trace_id != digest_input.trace_id
        || request.resource_org_id != digest_input.resource_org_id
        || request.network_id != digest_input.network_id
    {
        return Err(ErrorCode::CapOperationDigestMismatch);
    }
    let digest = operation_digest(digest_input).map_err(|_| ErrorCode::PolicyDigestInputInvalid)?;
    if grant.operation_digest != digest
        || grant.task_id != request.task_id
        || grant.resource != request.resource
        || request.trace_budget.budget_hash != grant.trace_budget_hash
    {
        return Err(ErrorCode::CapOperationDigestMismatch);
    }
    verify_grant(
        grant,
        &request.network_id,
        &digest_input.constitution_hash,
        now,
        keyring,
    )?;
    verify_record(
        &request.trace_budget,
        &request.trace_budget.root_signature,
        &["root_signature"],
        keyring
            .human_keys
            .get(&request.requester.principal_id)
            .ok_or(ErrorCode::ApprovalHumanRequired)?,
    )?;

    let aggregate = if grant.risk_class == RiskClass::A
        && matches!(grant.side_effect, SideEffect::None | SideEffect::Reversible)
    {
        if !approvals.is_empty()
            || !grant.approval_refs.is_empty()
            || grant.execution_fence.is_some()
            || !grant.revocation_proofs.is_empty()
            || request.impact_checkpoint.is_some()
        {
            return Err(ErrorCode::PolicyRiskEscalationDenied);
        }
        grant.risk_class
    } else {
        validate_dangerous(
            request,
            grant,
            approvals,
            expected_revocation_challenge,
            now,
            keyring,
        )?
    };

    let usage_after = request
        .impact_checkpoint
        .as_ref()
        .map(usage_after)
        .transpose()?;
    let mut decision = Decision {
        record_type: "Decision".into(),
        decision_id: format!("decision-{}", request.task_id),
        decision: DecisionKind::Allow,
        risk_class: grant.risk_class,
        aggregate_risk_class: aggregate,
        policy_hash: resource_policy_hash,
        operation_digest: digest,
        trace_budget_hash: request.trace_budget.budget_hash.clone(),
        checkpoint_id: request
            .impact_checkpoint
            .as_ref()
            .map(|checkpoint| checkpoint.checkpoint_id.clone()),
        usage_after,
        constraints: grant.constraints.clone(),
        reason_codes: Vec::new(),
        decided_at,
        resource_org_signature: Signature {
            key_id: resource_key_id.into(),
            algorithm: "Ed25519".into(),
            value: String::new(),
        },
    };
    let unsigned = value_without_fields(&decision, &["resource_org_signature"])?;
    let signature =
        sign_jcs(resource_signing_key, &unsigned).map_err(|_| ErrorCode::EnvInvalidSignature)?;
    decision.resource_org_signature = signature_value(resource_key_id, signature);
    Ok(decision)
}

fn validate_dangerous(
    request: &DecisionRequest,
    grant: &a2a_protocol::CapabilityGrant,
    approvals: &[ApprovalRecord],
    expected_revocation_challenge: &str,
    now: &str,
    keyring: &Keyring,
) -> Result<RiskClass, ErrorCode> {
    if !grant.single_use || grant.execution_fence.is_none() {
        return Err(ErrorCode::CapActionDenied);
    }
    let group_id = grant
        .dual_control_group_id
        .as_ref()
        .ok_or(ErrorCode::ApprovalDualControlRequired)?;
    if approvals.len() < 2 || grant.approval_refs.len() < 2 {
        return Err(ErrorCode::ApprovalDualControlRequired);
    }
    let mut principals = BTreeSet::new();
    let mut organizations = BTreeSet::new();
    for approval in approvals {
        if approval.network_id != grant.network_id {
            return Err(ErrorCode::EnvNetworkMismatch);
        }
        if !approval
            .approver
            .authn_context
            .amr
            .iter()
            .any(|method| method == "mfa")
        {
            return Err(ErrorCode::ApprovalMfaRequired);
        }
        if approval.decision != ApprovalDecision::Approve {
            return Err(ErrorCode::PolicyDenied);
        }
        if approval.dual_control_group_id != *group_id
            || !grant.approval_refs.contains(&approval.approval_id)
        {
            return Err(ErrorCode::CapApprovalMismatch);
        }
        if approval.task_id != grant.task_id
            || approval.operation_digest != grant.operation_digest
            || approval.risk_class != grant.risk_class
        {
            return Err(ErrorCode::ApprovalDigestMismatch);
        }
        if approval.revocation_epochs != grant.revocation_epochs {
            return Err(ErrorCode::ApprovalToctouDetected);
        }
        require_live(now, &approval.issued_at, &approval.expires_at)
            .map_err(|_| ErrorCode::ApprovalExpired)?;
        if keyring.principal_organization(&approval.approver.principal_id)?
            != approval.approver.org_id
        {
            return Err(ErrorCode::IdCrossOrgAuthorityDenied);
        }
        verify_record(
            approval,
            &approval.human_signature,
            &["human_signature"],
            keyring
                .human_keys
                .get(&approval.approver.principal_id)
                .ok_or(ErrorCode::ApprovalHumanRequired)?,
        )?;
        principals.insert(approval.approver.principal_id.clone());
        organizations.insert(approval.approver.org_id.clone());
    }
    if principals.len() < 2
        || !organizations.contains(&grant.subject.org_id)
        || !organizations.contains(&grant.audience.org_id)
    {
        return Err(ErrorCode::ApprovalDualControlRequired);
    }

    let mut active_proof_orgs = BTreeSet::new();
    for proof in &grant.revocation_proofs {
        let (expected_subject_id, expected_subject_type) =
            if proof.issuer_org_id == grant.revocation_epochs.caller_org.org_id {
                (
                    grant.subject.principal_id.as_str(),
                    RevocationSubjectType::Principal,
                )
            } else if proof.issuer_org_id == grant.revocation_epochs.resource_org.org_id {
                (
                    grant.revocation_epochs.resource_org.org_id.as_str(),
                    RevocationSubjectType::Organization,
                )
            } else {
                return Err(ErrorCode::IdRevocationStateStale);
            };
        verify_revocation_proof(
            proof,
            &grant.network_id,
            now,
            expected_revocation_challenge,
            expected_subject_id,
            expected_subject_type,
            keyring,
        )?;
        if proof.status != SubjectStatus::Active {
            return Err(ErrorCode::IdSubjectRevoked);
        }
        if proof.issuer_org_id == grant.revocation_epochs.caller_org.org_id {
            if proof.revocation_epoch > grant.revocation_epochs.caller_org.epoch {
                return Err(ErrorCode::CapRevocationEpochStale);
            }
            if proof.revocation_epoch == grant.revocation_epochs.caller_org.epoch {
                active_proof_orgs.insert(proof.issuer_org_id.clone());
            }
        }
        if proof.issuer_org_id == grant.revocation_epochs.resource_org.org_id {
            if proof.revocation_epoch > grant.revocation_epochs.resource_org.epoch {
                return Err(ErrorCode::CapRevocationEpochStale);
            }
            if proof.revocation_epoch == grant.revocation_epochs.resource_org.epoch {
                active_proof_orgs.insert(proof.issuer_org_id.clone());
            }
        }
    }
    if !active_proof_orgs.contains(&grant.revocation_epochs.caller_org.org_id)
        || !active_proof_orgs.contains(&grant.revocation_epochs.resource_org.org_id)
    {
        return Err(ErrorCode::IdRevocationStateStale);
    }

    let checkpoint = request
        .impact_checkpoint
        .as_ref()
        .ok_or(ErrorCode::PolicyTraceCheckpointStale)?;
    validate_checkpoint(checkpoint, request, now, keyring)?;
    Ok(checkpoint_risk(grant.risk_class, checkpoint, request))
}

fn validate_checkpoint(
    checkpoint: &ImpactCheckpoint,
    request: &DecisionRequest,
    now: &str,
    keyring: &Keyring,
) -> Result<(), ErrorCode> {
    if checkpoint.network_id != request.network_id
        || checkpoint.resource_org_id != request.resource_org_id
        || checkpoint.trace_id != request.trace_id
        || checkpoint.state != CheckpointState::Reserved
    {
        return Err(ErrorCode::PolicyTraceCheckpointStale);
    }
    require_live(
        now,
        &checkpoint.lease.reserved_at,
        &checkpoint.lease.expires_at,
    )
    .map_err(|_| ErrorCode::PolicyTraceCheckpointStale)?;
    verify_record(
        checkpoint,
        &checkpoint.checkpoint_signature,
        &["checkpoint_signature"],
        keyring.organization_key_for(
            &checkpoint.resource_org_id,
            &checkpoint.checkpoint_signature.key_id,
        )?,
    )?;
    let after = usage_after(checkpoint)?;
    let budget = &request.trace_budget;
    if after.cost.cmp_value(&budget.max_cost) == std::cmp::Ordering::Greater
        || after.effect_count > budget.max_effect_count
        || after.affected_upper_bound > budget.max_affected_upper_bound
    {
        return Err(ErrorCode::PolicyTraceBudgetExceeded);
    }
    Ok(())
}

fn usage_after(checkpoint: &ImpactCheckpoint) -> Result<Usage, ErrorCode> {
    Ok(Usage {
        cost: checkpoint
            .usage_before
            .cost
            .checked_add(&checkpoint.requested_delta.cost)
            .map_err(|_| ErrorCode::PolicyDigestInputInvalid)?,
        effect_count: checkpoint
            .usage_before
            .effect_count
            .checked_add(checkpoint.requested_delta.effect_count)
            .ok_or(ErrorCode::PolicyTraceBudgetExceeded)?,
        affected_upper_bound: checkpoint
            .usage_before
            .affected_upper_bound
            .checked_add(checkpoint.requested_delta.affected_upper_bound)
            .ok_or(ErrorCode::PolicyTraceBudgetExceeded)?,
    })
}

fn checkpoint_risk(
    risk: RiskClass,
    checkpoint: &ImpactCheckpoint,
    request: &DecisionRequest,
) -> RiskClass {
    if checkpoint.requested_delta.affected_upper_bound > 1
        || checkpoint.usage_before.effect_count > 0
        || request.trace_budget.max_effect_count > 1
    {
        return RiskClass::C;
    }
    risk
}
