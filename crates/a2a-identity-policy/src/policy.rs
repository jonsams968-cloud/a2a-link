use crate::capability::verify_grant;
use crate::identity::verify_revocation_proof;
use crate::support::{require_live, signature_value, value_without_fields, verify_record, Keyring};
use a2a_crypto::{operation_digest, sha256_jcs, sign_jcs};
use a2a_protocol::{
    ApprovalDecision, ApprovalRecord, BoundedPreAuthorization, CheckpointState, Decision,
    DecisionKind, DecisionRequest, ErrorCode, ImpactCheckpoint, OperationDigestInput,
    PreAuthorizationAudit, PreAuthorizedTask, RevocationSubjectType, RiskClass, SideEffect,
    Signature, SubjectStatus, Usage, M2_SPEC_VERSION,
};
use ed25519_dalek::SigningKey;
use std::cmp::Ordering;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationChallenge(String);

impl RevocationChallenge {
    pub fn new(value: impl Into<String>) -> Result<Self, ErrorCode> {
        let value = value.into();
        if value.trim().is_empty() {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn derive_child(&self, suffix: &str) -> Result<Self, ErrorCode> {
        if suffix.is_empty() {
            return Err(ErrorCode::IdRevocationStateStale);
        }
        Self::new(format!("{}:{suffix}", self.0))
    }
}

pub struct PolicyEvaluation<'a> {
    pub request: &'a DecisionRequest,
    pub digest_input: &'a OperationDigestInput,
    pub grant: &'a a2a_protocol::CapabilityGrant,
    pub approvals: &'a [ApprovalRecord],
    pub expected_revocation_challenge: Option<&'a RevocationChallenge>,
    pub resource_policy_hash: String,
    pub decided_at: String,
}

#[derive(Clone, Copy)]
pub struct PreAuthorizationContext<'a> {
    pub mandate: &'a BoundedPreAuthorization,
    pub task: &'a PreAuthorizedTask,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PreAuthorizedPolicyOutcome {
    pub decision: Decision,
    pub audit: PreAuthorizationAudit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedPreAuthValidation {
    pub usage_before: Usage,
    pub requested_delta: Usage,
    pub usage_after: Usage,
    pub approval_threshold: Usage,
    pub aggregate_caps: Usage,
    pub escalate: bool,
    pub reason_codes: Vec<String>,
    pub aggregate_risk_class: RiskClass,
}

struct PolicyRun {
    decision: Decision,
    audit: Option<PreAuthorizationAudit>,
}

pub fn evaluate_policy(
    evaluation: PolicyEvaluation<'_>,
    now: &str,
    keyring: &Keyring,
    resource_signing_key: &SigningKey,
    resource_key_id: &str,
) -> Result<Decision, ErrorCode> {
    evaluate_policy_full(
        evaluation,
        None,
        now,
        keyring,
        resource_signing_key,
        resource_key_id,
    )
    .map(|run| run.decision)
}

pub fn evaluate_policy_with_preauth(
    evaluation: PolicyEvaluation<'_>,
    preauth: PreAuthorizationContext<'_>,
    now: &str,
    keyring: &Keyring,
    resource_signing_key: &SigningKey,
    resource_key_id: &str,
) -> Result<PreAuthorizedPolicyOutcome, ErrorCode> {
    let run = evaluate_policy_full(
        evaluation,
        Some(preauth),
        now,
        keyring,
        resource_signing_key,
        resource_key_id,
    )?;
    Ok(PreAuthorizedPolicyOutcome {
        decision: run.decision,
        audit: run.audit.ok_or(ErrorCode::PolicyDenied)?,
    })
}

fn evaluate_policy_full(
    evaluation: PolicyEvaluation<'_>,
    preauth: Option<PreAuthorizationContext<'_>>,
    now: &str,
    keyring: &Keyring,
    resource_signing_key: &SigningKey,
    resource_key_id: &str,
) -> Result<PolicyRun, ErrorCode> {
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

    let (aggregate, usage_after, decision_kind, reason_codes, audit) =
        if let Some(context) = preauth {
            let validated = validate_bounded_preauth(
                context.mandate,
                context.task,
                request,
                &digest,
                grant,
                now,
                keyring,
            )?;
            let decision_kind = if validated.escalate {
                DecisionKind::RequireApproval
            } else {
                DecisionKind::Allow
            };
            let audit = PreAuthorizationAudit {
                record_type: "PreAuthorizationAudit".into(),
                spec_version: M2_SPEC_VERSION.into(),
                preauth_id: context.mandate.preauth_id.clone(),
                mandate_hash: context.mandate.mandate_hash.clone(),
                operation_digest: digest.clone(),
                use_sequence: context.task.use_sequence,
                decision: decision_kind,
                audit_event: if validated.escalate {
                    "policy.aggregate_impact".into()
                } else {
                    "policy.bounded_preauth_used".into()
                },
                reason_codes: validated.reason_codes.clone(),
                usage_before: validated.usage_before.clone(),
                requested_delta: validated.requested_delta.clone(),
                usage_after: validated.usage_after.clone(),
                approval_threshold: validated.approval_threshold.clone(),
                aggregate_caps: validated.aggregate_caps.clone(),
                decided_at: decided_at.clone(),
            };
            (
                validated.aggregate_risk_class,
                Some(validated.usage_after),
                decision_kind,
                validated.reason_codes,
                Some(audit),
            )
        } else {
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
                let challenge =
                    expected_revocation_challenge.ok_or(ErrorCode::IdRevocationStateStale)?;
                validate_dangerous(request, grant, approvals, challenge, now, keyring)?
            };
            let usage_after = request
                .impact_checkpoint
                .as_ref()
                .map(usage_after)
                .transpose()?;
            (
                aggregate,
                usage_after,
                DecisionKind::Allow,
                Vec::new(),
                None,
            )
        };
    let mut decision = Decision {
        record_type: "Decision".into(),
        decision_id: format!("decision-{}", request.task_id),
        decision: decision_kind,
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
        reason_codes,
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
    Ok(PolicyRun { decision, audit })
}

pub fn validate_bounded_preauth(
    mandate: &BoundedPreAuthorization,
    task: &PreAuthorizedTask,
    request: &DecisionRequest,
    digest: &str,
    grant: &a2a_protocol::CapabilityGrant,
    now: &str,
    keyring: &Keyring,
) -> Result<BoundedPreAuthValidation, ErrorCode> {
    if mandate.record_type != "BoundedPreAuthorization"
        || task.record_type != "PreAuthorizedTask"
        || mandate.spec_version != M2_SPEC_VERSION
        || task.spec_version != M2_SPEC_VERSION
    {
        return Err(ErrorCode::PolicyDenied);
    }
    if mandate.network_id != request.network_id
        || mandate.network_id != grant.network_id
        || mandate.constitution_hash != grant.constitution_hash
        || mandate.resource_org_id != request.resource_org_id
        || mandate.resource != request.resource
        || mandate.issuer.org_id == mandate.resource_org_id
    {
        return Err(ErrorCode::PolicyDenied);
    }
    if mandate.preauth_id.is_empty() || mandate.nonce.is_empty() {
        return Err(ErrorCode::PolicyDenied);
    }
    if mandate.delegation_depth > 2 {
        return Err(ErrorCode::CapDelegationDepthExceeded);
    }
    if mandate.approval_refs.len() < 2
        || mandate
            .dual_control_group_id
            .as_deref()
            .is_none_or(str::is_empty)
    {
        return Err(ErrorCode::ApprovalDualControlRequired);
    }
    let mut approval_ids = BTreeSet::new();
    for approval_id in &mandate.approval_refs {
        if approval_id.is_empty() || !approval_ids.insert(approval_id) {
            return Err(ErrorCode::ApprovalDualControlRequired);
        }
    }
    require_live(now, &mandate.not_before, &mandate.expires_at).map_err(|error| match error {
        ErrorCode::CapNotYetValid => ErrorCode::CapNotYetValid,
        _ => ErrorCode::CapExpired,
    })?;

    let unsigned_mandate = value_without_fields(
        mandate,
        &["mandate_hash", "issuer_signature", "resource_org_signature"],
    )?;
    let mandate_hash = sha256_jcs(&unsigned_mandate).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if mandate.mandate_hash != mandate_hash {
        return Err(ErrorCode::CapInvalidSignature);
    }
    verify_record(
        mandate,
        &mandate.issuer_signature,
        &["issuer_signature", "resource_org_signature"],
        keyring.organization_key_for(&mandate.issuer.org_id, &mandate.issuer_signature.key_id)?,
    )
    .map_err(|error| match error {
        ErrorCode::IdCrossOrgAuthorityDenied => ErrorCode::IdCrossOrgAuthorityDenied,
        _ => ErrorCode::CapInvalidSignature,
    })?;
    verify_record(
        mandate,
        &mandate.resource_org_signature,
        &["issuer_signature", "resource_org_signature"],
        keyring.organization_key_for(
            &mandate.resource_org_id,
            &mandate.resource_org_signature.key_id,
        )?,
    )
    .map_err(|error| match error {
        ErrorCode::IdCrossOrgAuthorityDenied => ErrorCode::IdCrossOrgAuthorityDenied,
        _ => ErrorCode::CapInvalidSignature,
    })?;

    if request.requester.key_epoch != mandate.holder.key_epoch {
        return Err(ErrorCode::IdKeyEpochStale);
    }
    if request.requester != mandate.holder {
        return Err(ErrorCode::CapSubjectMismatch);
    }
    if mandate.revocation_epochs != grant.revocation_epochs {
        return Err(ErrorCode::CapRevocationEpochStale);
    }
    if !mandate.allowed_actions.contains(&request.operation)
        || grant.operation != request.operation
        || !matches!(
            request.operation,
            a2a_protocol::Action::Prepare | a2a_protocol::Action::Commit
        )
    {
        return Err(ErrorCode::CapActionDenied);
    }
    validate_preauth_risk(mandate, grant)?;
    validate_preauth_constraints(&grant.constraints, &mandate.per_task_caps)?;
    validate_mandate_limits(mandate)?;

    if task.preauth_id != mandate.preauth_id
        || task.mandate_hash != mandate.mandate_hash
        || task.operation_digest != digest
        || task.operation_digest != grant.operation_digest
        || task.approval_threshold != mandate.approval_threshold
    {
        return Err(ErrorCode::CapOperationDigestMismatch);
    }
    let checkpoint = request
        .impact_checkpoint
        .as_ref()
        .ok_or(ErrorCode::PolicyTraceCheckpointStale)?;
    validate_checkpoint(checkpoint, request, now, keyring)?;
    if task.use_sequence == 0
        || task.use_sequence > u64::from(mandate.max_uses)
        || checkpoint.sequence != task.use_sequence
        || checkpoint.usage_before != task.usage_before
        || checkpoint.requested_delta != task.requested_delta
    {
        return Err(ErrorCode::PolicyTraceCheckpointStale);
    }
    if checkpoint
        .requested_delta
        .cost
        .cmp_value(&mandate.per_task_caps.max_cost)
        == Ordering::Greater
        || checkpoint.requested_delta.effect_count > mandate.per_task_caps.max_effect_count
    {
        return Err(ErrorCode::CapBudgetExceeded);
    }
    let after = usage_after(checkpoint)?;
    if after.cost.cmp_value(&mandate.aggregate_caps.cost) == Ordering::Greater
        || after.effect_count > mandate.aggregate_caps.effect_count
        || after.affected_upper_bound > mandate.aggregate_caps.affected_upper_bound
    {
        return Err(ErrorCode::PolicyTraceBudgetExceeded);
    }
    let escalate = after.cost.cmp_value(&mandate.approval_threshold.cost) != Ordering::Less
        || after.effect_count >= mandate.approval_threshold.effect_count
        || after.affected_upper_bound >= mandate.approval_threshold.affected_upper_bound;
    let mut aggregate_risk_class = checkpoint_risk(grant.risk_class, checkpoint, request);
    if escalate {
        aggregate_risk_class = max_risk(aggregate_risk_class, RiskClass::B);
    }
    Ok(BoundedPreAuthValidation {
        usage_before: checkpoint.usage_before.clone(),
        requested_delta: checkpoint.requested_delta.clone(),
        usage_after: after,
        approval_threshold: mandate.approval_threshold.clone(),
        aggregate_caps: mandate.aggregate_caps.clone(),
        escalate,
        reason_codes: if escalate {
            vec!["aggregate_impact".into()]
        } else {
            Vec::new()
        },
        aggregate_risk_class,
    })
}

fn validate_preauth_risk(
    mandate: &BoundedPreAuthorization,
    grant: &a2a_protocol::CapabilityGrant,
) -> Result<(), ErrorCode> {
    if mandate.risk_ceiling == RiskClass::C
        || mandate.side_effect_ceiling == SideEffect::Irreversible
        || grant.risk_class == RiskClass::C
        || grant.side_effect == SideEffect::Irreversible
    {
        return Err(ErrorCode::PolicyRiskEscalationDenied);
    }
    match mandate.risk_ceiling {
        RiskClass::A => {
            if mandate.risk_b_opt_in
                || !matches!(
                    mandate.side_effect_ceiling,
                    SideEffect::None | SideEffect::Reversible
                )
            {
                return Err(ErrorCode::PolicyRiskEscalationDenied);
            }
        }
        RiskClass::B => {
            if !mandate.risk_b_opt_in
                || !matches!(
                    mandate.side_effect_ceiling,
                    SideEffect::Reversible | SideEffect::Compensatable
                )
            {
                return Err(ErrorCode::PolicyRiskEscalationDenied);
            }
        }
        RiskClass::C => return Err(ErrorCode::PolicyRiskEscalationDenied),
    }
    if risk_rank(grant.risk_class) > risk_rank(mandate.risk_ceiling) {
        return Err(ErrorCode::PolicyRiskEscalationDenied);
    }
    let pair_allowed = match (grant.risk_class, grant.side_effect) {
        (RiskClass::A, SideEffect::None | SideEffect::Reversible) => true,
        (RiskClass::B, SideEffect::Reversible | SideEffect::Compensatable) => mandate.risk_b_opt_in,
        _ => false,
    };
    if !pair_allowed
        || side_effect_rank(grant.side_effect) > side_effect_rank(mandate.side_effect_ceiling)
    {
        return Err(ErrorCode::PolicyRiskEscalationDenied);
    }
    Ok(())
}

fn validate_preauth_constraints(
    grant: &a2a_protocol::NormalizedConstraints,
    caps: &a2a_protocol::NormalizedConstraints,
) -> Result<(), ErrorCode> {
    if grant.max_cost.cmp_value(&caps.max_cost) == Ordering::Greater
        || grant.max_effect_count > caps.max_effect_count
        || grant.rate_limit.count > caps.rate_limit.count
        || grant.rate_limit.window_seconds < caps.rate_limit.window_seconds
        || grant.data_scope != caps.data_scope
        || grant.max_delegation_depth > caps.max_delegation_depth
        || !grant
            .regions
            .iter()
            .all(|region| caps.regions.contains(region))
    {
        return Err(ErrorCode::CapAttenuationViolation);
    }
    Ok(())
}

fn validate_mandate_limits(mandate: &BoundedPreAuthorization) -> Result<(), ErrorCode> {
    if mandate.max_uses == 0 {
        return Err(ErrorCode::PolicyDenied);
    }
    let zero = a2a_protocol::DecimalString::new("0").map_err(|_| ErrorCode::PolicyDenied)?;
    let threshold_zero = mandate.approval_threshold.cost.cmp_value(&zero) == Ordering::Equal
        && mandate.approval_threshold.effect_count == 0
        && mandate.approval_threshold.affected_upper_bound == 0;
    if threshold_zero
        || mandate
            .approval_threshold
            .cost
            .cmp_value(&mandate.aggregate_caps.cost)
            == Ordering::Greater
        || mandate.approval_threshold.effect_count > mandate.aggregate_caps.effect_count
        || mandate.approval_threshold.affected_upper_bound
            > mandate.aggregate_caps.affected_upper_bound
    {
        return Err(ErrorCode::PolicyDenied);
    }
    Ok(())
}

fn risk_rank(risk: RiskClass) -> u8 {
    match risk {
        RiskClass::A => 0,
        RiskClass::B => 1,
        RiskClass::C => 2,
    }
}

fn max_risk(left: RiskClass, right: RiskClass) -> RiskClass {
    if risk_rank(left) >= risk_rank(right) {
        left
    } else {
        right
    }
}

fn side_effect_rank(side_effect: SideEffect) -> u8 {
    match side_effect {
        SideEffect::None => 0,
        SideEffect::Reversible => 1,
        SideEffect::Compensatable => 2,
        SideEffect::Irreversible => 3,
    }
}

fn validate_dangerous(
    request: &DecisionRequest,
    grant: &a2a_protocol::CapabilityGrant,
    approvals: &[ApprovalRecord],
    expected_revocation_challenge: &RevocationChallenge,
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
            expected_revocation_challenge.as_str(),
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
