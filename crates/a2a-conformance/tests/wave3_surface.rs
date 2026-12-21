use a2a_crypto::sign_jcs;
use a2a_identity_policy::{
    enforce_proof_provenance, sign_surface_descriptor, signature_value, verify_surface_descriptor,
    Keyring,
};
use a2a_protocol::{
    A2aAgentCard, Action, CapabilityCard, CapabilityLease, EndpointRef, ErrorCode, FenceMode,
    ProofAttestation, ProofGrade, ProofProvenance, RiskClass, SideEffect, Signature,
    SurfaceDescriptor, SurfaceMode, PROOF_SPEC_VERSION, SURFACE_SPEC_VERSION,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};

const NETWORK: &str = "net-wave3";
const ORG_A: &str = "org-a";
const ORG_B: &str = "org-b";
const ORG_C: &str = "org-c";
const NOW: &str = "2026-12-21T12:00:00Z";
const ISSUED: &str = "2026-12-21T11:00:00Z";
const EXPIRES: &str = "2026-12-22T11:00:00Z";

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn empty_signature(key_id: &str) -> Signature {
    Signature {
        key_id: key_id.into(),
        algorithm: "Ed25519".into(),
        value: String::new(),
    }
}

fn sign_object<T: serde::Serialize>(
    value: &T,
    excluded: &[&str],
    key: &SigningKey,
    key_id: &str,
) -> Signature {
    let mut value = serde_json::to_value(value).unwrap();
    let object = value.as_object_mut().unwrap();
    for field in excluded {
        object.remove(*field);
    }
    signature_value(key_id, sign_jcs(key, &value).unwrap())
}

fn keyring() -> (Keyring, SigningKey, SigningKey, SigningKey) {
    let subject = key(2);
    let auditor = key(3);
    let rogue = key(4);
    let mut keyring = Keyring::default();
    keyring.insert_org_key(ORG_B, "org-b-root", subject.verifying_key());
    keyring.insert_attestation_key(ORG_A, "auditor-root", auditor.verifying_key());
    keyring.insert_attestation_key(ORG_C, "rogue-root", rogue.verifying_key());
    (keyring, subject, auditor, rogue)
}

#[allow(clippy::too_many_arguments)]
fn provenance(
    grade: ProofGrade,
    scope: &str,
    statement_key: &SigningKey,
    attestation_signer: Option<(&SigningKey, &str, &str)>,
) -> ProofProvenance {
    let statement_hash = "sha256:statement";
    let mut attestation = attestation_signer.map(|(signer, signer_key_id, verified_by)| {
        let mut attestation = ProofAttestation {
            record_type: "ProofAttestation".into(),
            spec_version: PROOF_SPEC_VERSION.into(),
            attestation_id: "att-1".into(),
            network_id: NETWORK.into(),
            subject_org_id: ORG_B.into(),
            scope: scope.into(),
            statement_hash: statement_hash.into(),
            verified_by: verified_by.into(),
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            signature: empty_signature(signer_key_id),
        };
        attestation.signature = sign_object(&attestation, &["signature"], signer, signer_key_id);
        attestation
    });
    let mut provenance = ProofProvenance {
        grade,
        network_id: NETWORK.into(),
        subject_org_id: ORG_B.into(),
        scope: scope.into(),
        statement_hash: statement_hash.into(),
        issued_at: ISSUED.into(),
        expires_at: EXPIRES.into(),
        attestation_ref: attestation.as_ref().map(|_| "att-1".into()),
        attestation: attestation.take(),
        statement_signature: empty_signature("org-b-root"),
    };
    provenance.statement_signature = sign_object(
        &provenance,
        &["statement_signature", "attestation"],
        statement_key,
        "org-b-root",
    );
    provenance
}

#[test]
fn proof_claimed_and_attested_grades_are_explicit_and_fail_closed() {
    let (ring, subject, auditor, rogue) = keyring();
    let claimed = provenance(ProofGrade::Claimed, "ordinary:read", &subject, None);
    assert_eq!(
        enforce_proof_provenance(
            "ordinary:read",
            Some(&claimed),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        )
        .unwrap(),
        ProofGrade::Claimed
    );

    assert_eq!(
        enforce_proof_provenance(
            "attested:read",
            Some(&claimed),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        ),
        Err(ErrorCode::PolicyDenied)
    );
    assert_eq!(
        enforce_proof_provenance(
            "high_sensitivity:read",
            None,
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        ),
        Err(ErrorCode::PolicyDenied)
    );

    let attested = provenance(
        ProofGrade::Attested,
        "high_sensitivity:read",
        &subject,
        Some((&auditor, "auditor-root", ORG_A)),
    );
    assert_eq!(
        enforce_proof_provenance(
            "high_sensitivity:read",
            Some(&attested),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        )
        .unwrap(),
        ProofGrade::Attested
    );

    let self_attested = provenance(
        ProofGrade::Attested,
        "attested:read",
        &subject,
        Some((&auditor, "auditor-root", ORG_B)),
    );
    assert_eq!(
        enforce_proof_provenance(
            "attested:read",
            Some(&self_attested),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        ),
        Err(ErrorCode::IdCrossOrgAuthorityDenied)
    );

    let untrusted = provenance(
        ProofGrade::Attested,
        "attested:read",
        &subject,
        Some((&rogue, "unknown-root", ORG_C)),
    );
    assert_eq!(
        enforce_proof_provenance(
            "attested:read",
            Some(&untrusted),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        ),
        Err(ErrorCode::PolicyDenied)
    );

    let mut missing_attestation = attested.clone();
    missing_attestation.attestation = None;
    assert_eq!(
        enforce_proof_provenance(
            "high_sensitivity:read",
            Some(&missing_attestation),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        ),
        Err(ErrorCode::PolicyDenied)
    );

    assert_eq!(
        enforce_proof_provenance(
            "high_sensitivity:read",
            Some(&attested),
            NETWORK,
            ORG_B,
            "sha256:statement",
            "2026-12-23T00:00:00Z",
            &ring,
        ),
        Err(ErrorCode::PolicyDenied)
    );
}

#[test]
fn attestation_roots_are_isolated_by_verified_by_and_key_id() {
    let (ring, subject, _auditor, rogue) = keyring();

    // `rogue-root` exists globally, but only under ORG_C. Claiming ORG_A as
    // the verifier with that key id must fail as cross-authority, not verify.
    let cross_key_id = provenance(
        ProofGrade::Attested,
        "attested:read",
        &subject,
        Some((&rogue, "rogue-root", ORG_A)),
    );
    assert_eq!(
        enforce_proof_provenance(
            "attested:read",
            Some(&cross_key_id),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        ),
        Err(ErrorCode::IdCrossOrgAuthorityDenied)
    );

    // Subject self-signs an attestation, then rewrites verified_by to a
    // different registered verifier: the signature must fail closed.
    let mut rewritten = provenance(
        ProofGrade::Attested,
        "attested:read",
        &subject,
        Some((&subject, "auditor-root", ORG_B)),
    );
    rewritten.attestation.as_mut().unwrap().verified_by = ORG_A.into();
    rewritten.statement_signature = sign_object(
        &rewritten,
        &["statement_signature", "attestation"],
        &subject,
        "org-b-root",
    );
    assert_eq!(
        enforce_proof_provenance(
            "attested:read",
            Some(&rewritten),
            NETWORK,
            ORG_B,
            "sha256:statement",
            NOW,
            &ring,
        ),
        Err(ErrorCode::EnvInvalidSignature)
    );
}

#[test]
fn surface_descriptor_signs_verifies_and_links_by_join_key() {
    let (mut ring, _subject, _auditor, _rogue) = keyring();
    let org_b = key(2);
    ring.insert_org_key(ORG_B, "org-b-root", org_b.verifying_key());
    let keyring = ring;
    let mut descriptor = SurfaceDescriptor {
        spec_version: SURFACE_SPEC_VERSION.into(),
        record_type: "SurfaceDescriptor".into(),
        descriptor_id: "surface-org-b-1".into(),
        network_id: NETWORK.into(),
        org_id: ORG_B.into(),
        resource: "a2a://org-b.example/data".into(),
        mode: SurfaceMode::ReadOnlyData,
        max_output_bytes: 4096,
        timeout_ms: 500,
        issued_at: ISSUED.into(),
        expires_at: EXPIRES.into(),
        signature: empty_signature("org-b-root"),
    };
    sign_surface_descriptor(&mut descriptor, &org_b, "org-b-root").unwrap();
    verify_surface_descriptor(&descriptor, NOW, &keyring).unwrap();
    assert!(verify_surface_descriptor(&descriptor, "2026-12-23T00:00:00Z", &keyring).is_err());

    let mut tampered = descriptor.clone();
    tampered.max_output_bytes += 1;
    assert!(verify_surface_descriptor(&tampered, NOW, &keyring).is_err());

    let card = CapabilityCard {
        record_type: "CapabilityCard".into(),
        card_id: "cap-b".into(),
        network_id: NETWORK.into(),
        provider: EndpointRef {
            org_id: ORG_B.into(),
            harness_id: "harness-b".into(),
            instance_id: "instance-b".into(),
        },
        resource: "a2a://org-b.example/data".into(),
        actions: vec![Action::Read],
        input_schema_hash: "sha256:in".into(),
        output_schema_hash: "sha256:out".into(),
        risk_class: RiskClass::A,
        side_effect: SideEffect::None,
        supports_prepare: false,
        supports_compensation: false,
        requires_human_approval: false,
        fence_mode: FenceMode::None,
        supports_authoritative_query: false,
        endpoint: "a2a://org-b.example".into(),
        lease: CapabilityLease {
            issued_at: ISSUED.into(),
            expires_at: EXPIRES.into(),
            lease_epoch: 1,
        },
        provider_key_id: "org-b-root".into(),
        card_signature: empty_signature("org-b-root"),
    };
    let view = A2aAgentCard::from_capability_card_with_surface(&card, Some(&descriptor));
    let extension = view.x_a2a_link.surface.expect("matched surface");
    assert!(extension.discovery_only);
    assert_eq!(extension.descriptor_id, "surface-org-b-1");
    assert_eq!(extension.max_output_bytes, 4096);

    let mut other = descriptor.clone();
    other.org_id = ORG_A.into();
    other.resource = "a2a://org-a.example/data".into();
    let unmatched = A2aAgentCard::from_capability_card_with_surface(&card, Some(&other));
    assert!(unmatched.x_a2a_link.surface.is_none());
}

#[test]
fn standalone_surface_schema_is_independent_and_has_twelve_fields() {
    let schema: Value = serde_json::from_str(include_str!(
        "../../../spec/surface/surface-descriptor-v0.1.json"
    ))
    .unwrap();
    let required = schema["required"].as_array().unwrap();
    let properties = schema["properties"].as_object().unwrap();
    assert_eq!(required.len(), 12);
    assert_eq!(properties.len(), 12);
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["spec_version"]["const"],
        json!("a2a-surface/v0.1")
    );
    assert_eq!(
        schema["properties"]["record_type"]["const"],
        json!("SurfaceDescriptor")
    );
}

#[test]
fn surface_descriptor_validation_matches_independent_schema_bounds() {
    let valid = SurfaceDescriptor {
        spec_version: SURFACE_SPEC_VERSION.into(),
        record_type: "SurfaceDescriptor".into(),
        descriptor_id: "surface_org-b:1.2-beta".into(),
        network_id: NETWORK.into(),
        org_id: ORG_B.into(),
        resource: "a2a://org-b.example/data".into(),
        mode: SurfaceMode::ReadOnlyData,
        max_output_bytes: 4096,
        timeout_ms: 500,
        issued_at: ISSUED.into(),
        expires_at: EXPIRES.into(),
        signature: empty_signature("org-b-root"),
    };
    valid.validate().unwrap();

    for descriptor_id in ["", "has space", "star*id", &"a".repeat(257)] {
        let mut invalid = valid.clone();
        invalid.descriptor_id = descriptor_id.into();
        assert_eq!(invalid.validate(), Err(ErrorCode::EnvPayloadInvalid));
    }
    for resource in [
        "",
        "a2a://",
        "a2a://org-b.example/*",
        "a2a://org-b.example/a b",
    ] {
        let mut invalid = valid.clone();
        invalid.resource = resource.into();
        assert_eq!(invalid.validate(), Err(ErrorCode::EnvPayloadInvalid));
    }
}
