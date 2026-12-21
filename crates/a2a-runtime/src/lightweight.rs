use crate::recovery::{OnlineRevocationOracle, PrecommitRevocationGuard};
use a2a_crypto::{operation_digest, sha256_jcs, sign_jcs};
use a2a_identity_policy::{
    detect_loop, enforce_proof_provenance, evaluate_policy, signature_value, validate_causal_child,
    validate_delegation, validate_envelope_domain, verify_ownership_chain, verify_record,
    verifying_key, Keyring, PolicyEvaluation, RevocationChallenge,
};
use a2a_protocol::{
    Action, AuditEvent, CapabilityGrant, Decision, DecisionRequest, Envelope, ErrorCode,
    HarnessRecord, IdentityChain, InstanceLease, OperationDigestInput, PrincipalRecord,
    ProofProvenance, ReconciliationState, RiskClass, SideEffect, TaskReceipt, TaskState,
};
use a2a_transport::{decode_envelope, open_envelope, BlindRelay};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

type CausalEdge = (String, String, String);

#[derive(Debug, Clone, Copy)]
pub struct DelegationParent<'a> {
    pub envelope: &'a Envelope,
    pub envelope_hash: &'a str,
    pub grant: &'a CapabilityGrant,
}

#[derive(Debug, Clone, Copy)]
pub struct OwnershipContext<'a> {
    pub principal: &'a PrincipalRecord,
    pub harness: &'a HarnessRecord,
    pub lease: &'a InstanceLease,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallbackRule {
    pub org_id: String,
    pub harness_id: String,
    pub resource_operation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedResourcePolicy {
    pub org_id: String,
    pub policy_hash: String,
    pub allowed_callbacks: Vec<CallbackRule>,
    pub signature: a2a_protocol::Signature,
}

impl SignedResourcePolicy {
    fn allows(&self, edge: &CausalEdge) -> bool {
        self.allowed_callbacks.iter().any(|rule| {
            rule.org_id == edge.0 && rule.harness_id == edge.1 && rule.resource_operation == edge.2
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct VerifiedRequest<'a> {
    pub envelope: &'a Envelope,
    pub plaintext: &'a [u8],
    pub request: Option<&'a DecisionRequest>,
}

pub struct LightweightExecution<'a> {
    pub wire: &'a [u8],
    pub preverified: Option<VerifiedRequest<'a>>,
    pub sender_verifying_key: &'a VerifyingKey,
    pub recipient_private_key: &'a [u8],
    pub keyring: &'a Keyring,
    pub ownership: OwnershipContext<'a>,
    pub resource_signing_key: &'a SigningKey,
    pub resource_key_id: &'a str,
    pub actor: IdentityChain,
    pub grant: &'a CapabilityGrant,
    pub digest_input: &'a OperationDigestInput,
    pub parent: Option<DelegationParent<'a>>,
    pub resource_policy: &'a SignedResourcePolicy,
    pub now: &'a str,
    /// Optional explicit proof provenance (`claimed` vs `attested`).
    pub proof_provenance: Option<&'a ProofProvenance>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LightweightOutcome {
    pub decision: Decision,
    pub receipt: TaskReceipt,
    pub audit_events: Vec<AuditEvent>,
    pub result: Value,
}

#[derive(Debug, Clone)]
pub struct PreparedLightweight {
    envelope: Envelope,
    request: DecisionRequest,
    decision: Decision,
    callback_allowed: bool,
}

#[derive(Debug, Default)]
pub struct LightweightGateway {
    org_id: String,
    visited_by_trace: BTreeMap<String, BTreeSet<CausalEdge>>,
    rate_windows: BTreeMap<(String, String), Vec<OffsetDateTime>>,
    receipt_sequences: BTreeMap<String, u64>,
    previous_receipt_hashes: BTreeMap<String, String>,
    previous_event_hash: Option<String>,
    event_sequence: u64,
}

impl LightweightGateway {
    pub fn new(org_id: impl Into<String>) -> Self {
        Self {
            org_id: org_id.into(),
            ..Self::default()
        }
    }

    /// Resume the signed audit hash chain from a previously persisted log.
    ///
    /// `previous_event_hash` is the JCS hash of the last stored event and
    /// `event_sequence` its sequence number, so new events continue the same
    /// chain instead of starting a fresh one.
    pub fn resume_audit_chain(&mut self, previous_event_hash: Option<String>, event_sequence: u64) {
        self.previous_event_hash = previous_event_hash;
        self.event_sequence = event_sequence;
    }

    pub fn prepare_local(
        &mut self,
        execution: &LightweightExecution<'_>,
    ) -> Result<PreparedLightweight, ErrorCode> {
        if execution.resource_policy.org_id != self.org_id {
            return Err(ErrorCode::PolicyDenied);
        }
        verify_record(
            execution.resource_policy,
            &execution.resource_policy.signature,
            &["signature"],
            execution.keyring.organization_key_for(
                &execution.resource_policy.org_id,
                &execution.resource_policy.signature.key_id,
            )?,
        )?;
        if execution.grant.risk_class != RiskClass::A
            || execution.grant.side_effect != SideEffect::None
            || execution.grant.operation != Action::Read
        {
            return Err(ErrorCode::PolicyRiskEscalationDenied);
        }
        let (envelope, request) = if let Some(preverified) = execution.preverified {
            if preverified.envelope.recipient.org_id != self.org_id {
                return Err(ErrorCode::EnvNetworkMismatch);
            }
            let request = match preverified.request {
                Some(request) => request.clone(),
                None => serde_json::from_slice(preverified.plaintext)
                    .map_err(|_| ErrorCode::EnvPayloadInvalid)?,
            };
            (preverified.envelope.clone(), request)
        } else {
            let relayed = BlindRelay.route(execution.wire)?;
            if relayed.destination_org_id != self.org_id {
                return Err(ErrorCode::EnvNetworkMismatch);
            }
            let verified =
                decode_envelope(&relayed.wire, execution.sender_verifying_key, execution.now)?;
            let owned_plaintext = open_envelope(&verified, execution.recipient_private_key)?;
            let request: DecisionRequest = serde_json::from_slice(&owned_plaintext)
                .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
            (verified.into_inner(), request)
        };
        validate_envelope_domain(
            &envelope,
            &execution.grant.network_id,
            &execution.grant.constitution_hash,
        )?;
        validate_hop_and_deadline(&envelope, execution.now)?;
        verify_ownership_chain(
            execution.ownership.principal,
            execution.ownership.harness,
            execution.ownership.lease,
            execution.keyring,
            execution.now,
        )?;
        if verifying_key(&execution.ownership.lease.instance_public_key)?
            != *execution.sender_verifying_key
            || envelope.sender.principal_id != execution.ownership.principal.principal_id
            || envelope.sender.harness_id != execution.ownership.harness.harness_id
            || envelope.sender.instance_id != execution.ownership.lease.instance_id
        {
            return Err(ErrorCode::IdOwnershipChainInvalid);
        }
        validate_attribution(&envelope, &request, execution)?;
        validate_parent(&envelope, execution.grant, execution.parent)?;
        let callback_allowed = execution
            .resource_policy
            .allows(&causal_edge(&envelope, &request));
        self.validate_loop(&envelope, &request, callback_allowed)?;
        enforce_proof_provenance(
            &execution.grant.constraints.data_scope,
            execution.proof_provenance,
            &execution.grant.network_id,
            &execution.grant.revocation_epochs.resource_org.org_id,
            &execution.grant.operation_digest,
            execution.now,
            execution.keyring,
        )?;

        let decision = evaluate_policy(
            PolicyEvaluation {
                request: &request,
                digest_input: execution.digest_input,
                grant: execution.grant,
                approvals: &[],
                expected_revocation_challenge: None,
                resource_policy_hash: execution.resource_policy.policy_hash.clone(),
                decided_at: execution.now.into(),
            },
            execution.now,
            execution.keyring,
            execution.resource_signing_key,
            execution.resource_key_id,
        )?;
        self.check_rate_limit(&envelope, execution.grant, execution.now)?;
        Ok(PreparedLightweight {
            envelope,
            request,
            decision,
            callback_allowed,
        })
    }

    pub fn commit_prepared<F>(
        &mut self,
        execution: &LightweightExecution<'_>,
        prepared: PreparedLightweight,
        read_handler: F,
    ) -> Result<LightweightOutcome, ErrorCode>
    where
        F: FnOnce(Value) -> Result<Value, ErrorCode>,
    {
        self.validate_loop(
            &prepared.envelope,
            &prepared.request,
            prepared.callback_allowed,
        )?;
        self.record_loop(&prepared.envelope, &prepared.request);
        let result = read_handler(prepared.request.parameters.clone())?;

        let receipt =
            self.sign_receipt(&prepared.envelope, &prepared.request, &result, execution)?;
        let cap_event = self.sign_audit(
            "cap.grant_issued",
            sha256_jcs(execution.grant).map_err(|_| ErrorCode::AuditWriteFailed)?,
            &prepared.envelope,
            execution,
        )?;
        let policy_event = self.sign_audit(
            "policy.decision_recorded",
            sha256_jcs(&prepared.decision).map_err(|_| ErrorCode::AuditWriteFailed)?,
            &prepared.envelope,
            execution,
        )?;
        Ok(LightweightOutcome {
            decision: prepared.decision,
            receipt,
            audit_events: vec![cap_event, policy_event],
            result,
        })
    }

    pub async fn execute<F, O>(
        &mut self,
        execution: LightweightExecution<'_>,
        oracle: &O,
        revocation: &mut PrecommitRevocationGuard,
        challenge: &RevocationChallenge,
        read_handler: F,
    ) -> Result<LightweightOutcome, ErrorCode>
    where
        F: FnOnce(Value) -> Result<Value, ErrorCode>,
        O: OnlineRevocationOracle,
    {
        let prepared = self.prepare_local(&execution)?;
        revocation
            .authorize(
                execution.grant,
                oracle,
                challenge,
                execution.now,
                execution.keyring,
            )
            .await?;
        self.commit_prepared(&execution, prepared, read_handler)
    }

    fn validate_loop(
        &self,
        envelope: &Envelope,
        request: &DecisionRequest,
        explicitly_allowed: bool,
    ) -> Result<(), ErrorCode> {
        let edge = causal_edge(envelope, request);
        if let Some(visited) = self.visited_by_trace.get(&envelope.trace_id) {
            detect_loop(visited, &edge, explicitly_allowed)?;
        }
        Ok(())
    }

    fn record_loop(&mut self, envelope: &Envelope, request: &DecisionRequest) {
        self.visited_by_trace
            .entry(envelope.trace_id.clone())
            .or_default()
            .insert(causal_edge(envelope, request));
    }

    fn check_rate_limit(
        &mut self,
        envelope: &Envelope,
        grant: &CapabilityGrant,
        now: &str,
    ) -> Result<(), ErrorCode> {
        let now = OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
        let limit = &grant.constraints.rate_limit;
        let window = Duration::seconds(i64::from(limit.window_seconds));
        let key = (envelope.recipient.org_id.clone(), grant.resource.clone());
        let entries = self.rate_windows.entry(key).or_default();
        entries.retain(|occurred| now - *occurred < window);
        if entries.len() >= limit.count as usize {
            return Err(ErrorCode::EnvRateLimited);
        }
        entries.push(now);
        Ok(())
    }

    fn sign_receipt(
        &mut self,
        envelope: &Envelope,
        request: &DecisionRequest,
        result: &Value,
        execution: &LightweightExecution<'_>,
    ) -> Result<TaskReceipt, ErrorCode> {
        let sequence = self
            .receipt_sequences
            .entry(request.task_id.clone())
            .or_default();
        *sequence += 1;
        let mut receipt = TaskReceipt {
            record_type: "TaskReceipt".into(),
            receipt_id: format!("receipt-{}", envelope.message_id),
            network_id: envelope.network_id.clone(),
            task_id: request.task_id.clone(),
            sequence: *sequence,
            previous_receipt_hash: self.previous_receipt_hashes.get(&request.task_id).cloned(),
            task_state: TaskState::Succeeded,
            actor: execution.actor.clone(),
            occurred_at: execution.now.into(),
            result_hash: Some(sha256_jcs(result).map_err(|_| ErrorCode::EnvPayloadInvalid)?),
            error: None,
            effect: None,
            reconciliation_state: ReconciliationState::NotApplicable,
            evidence_hashes: vec![],
            counter_signature: None,
            signature: empty_signature(execution.resource_key_id),
        };
        receipt.signature = sign_record(&receipt, execution)?;
        self.previous_receipt_hashes.insert(
            request.task_id.clone(),
            sha256_jcs(&receipt).map_err(|_| ErrorCode::RcptChainHashMismatch)?,
        );
        Ok(receipt)
    }

    fn sign_audit(
        &mut self,
        event_name: &str,
        event_payload_hash: String,
        envelope: &Envelope,
        execution: &LightweightExecution<'_>,
    ) -> Result<AuditEvent, ErrorCode> {
        self.event_sequence += 1;
        let mut event = AuditEvent {
            record_type: "AuditEvent".into(),
            catalog_version: "a2a-audit/v0.2".into(),
            event_id: format!("audit-{}-{}", envelope.message_id, self.event_sequence),
            network_id: envelope.network_id.clone(),
            trace_id: envelope.trace_id.clone(),
            task_id: Some(execution.digest_input.task_id.clone()),
            event_name: event_name.into(),
            actor: execution.actor.clone(),
            occurred_at: execution.now.into(),
            event_payload_hash,
            previous_event_hash: self.previous_event_hash.clone(),
            retention_class: "standard".into(),
            signature: empty_signature(execution.resource_key_id),
        };
        event.signature = sign_record(&event, execution)?;
        self.previous_event_hash =
            Some(sha256_jcs(&event).map_err(|_| ErrorCode::AuditWriteFailed)?);
        Ok(event)
    }
}

pub fn envelope_hash(envelope: &Envelope) -> Result<String, ErrorCode> {
    sha256_jcs(envelope).map_err(|_| ErrorCode::EnvPayloadInvalid)
}

fn validate_attribution(
    envelope: &Envelope,
    request: &DecisionRequest,
    execution: &LightweightExecution<'_>,
) -> Result<(), ErrorCode> {
    if envelope.sender != request.requester
        || envelope.sender != execution.grant.subject
        || envelope.sender != execution.digest_input.caller
        || envelope.recipient != execution.grant.audience
        || envelope.recipient != execution.digest_input.executor
        || envelope.capability_id.as_deref() != Some(execution.grant.capability_id.as_str())
        || request.task_id != execution.grant.task_id
        || request.parent_capability_id != execution.grant.parent_capability_id
    {
        return Err(ErrorCode::IdOwnershipChainInvalid);
    }
    Ok(())
}

fn validate_parent(
    envelope: &Envelope,
    grant: &CapabilityGrant,
    parent: Option<DelegationParent<'_>>,
) -> Result<(), ErrorCode> {
    match parent {
        Some(parent) => {
            validate_causal_child(parent.envelope, envelope, parent.envelope_hash)?;
            if envelope.hop.remaining >= parent.envelope.hop.remaining {
                return Err(ErrorCode::EnvHopLimitExceeded);
            }
            validate_delegation(parent.grant, grant)
        }
        None if envelope.causation_id.is_some()
            || envelope.parent_envelope_hash.is_some()
            || grant.parent_capability_id.is_some() =>
        {
            Err(ErrorCode::EnvCausationChainInvalid)
        }
        None => Ok(()),
    }
}

fn causal_edge(envelope: &Envelope, request: &DecisionRequest) -> CausalEdge {
    (
        envelope.sender.org_id.clone(),
        envelope.sender.harness_id.clone(),
        format!("{}:resource.read", request.resource),
    )
}

fn validate_hop_and_deadline(envelope: &Envelope, now: &str) -> Result<(), ErrorCode> {
    if envelope.hop.remaining == 0 || envelope.hop.remaining > 4 {
        return Err(ErrorCode::EnvHopLimitExceeded);
    }
    let now = OffsetDateTime::parse(now, &Rfc3339).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    let deadline = OffsetDateTime::parse(&envelope.deadline, &Rfc3339)
        .map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    if now >= deadline {
        return Err(ErrorCode::EnvDeadlineExceeded);
    }
    Ok(())
}

fn empty_signature(key_id: &str) -> a2a_protocol::Signature {
    a2a_protocol::Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}

fn sign_record<T: Serialize>(
    record: &T,
    execution: &LightweightExecution<'_>,
) -> Result<a2a_protocol::Signature, ErrorCode> {
    let mut value = serde_json::to_value(record).map_err(|_| ErrorCode::EnvPayloadInvalid)?;
    value
        .as_object_mut()
        .and_then(|object| object.remove("signature"))
        .ok_or(ErrorCode::EnvPayloadInvalid)?;
    if let Some(object) = value.as_object_mut() {
        object.remove("counter_signature");
    }
    let signature = sign_jcs(execution.resource_signing_key, &value)
        .map_err(|_| ErrorCode::EnvInvalidSignature)?;
    Ok(signature_value(execution.resource_key_id, signature))
}

pub fn lightweight_operation_digest(input: &OperationDigestInput) -> Result<String, ErrorCode> {
    operation_digest(input).map_err(|_| ErrorCode::PolicyDigestInputInvalid)
}
