//! Frozen v0.2.1 conformance matrix.
//!
//! This test binds every one of the 82 frozen test vectors in
//! `spec/v0.2.1/a2a-v0.2-test-vectors.json` to either a real, passing Rust
//! test function in this workspace or an explicit, frozen M2/M3 deferral.
//!
//! It fails the build if:
//! - a vector is missing from the matrix (or an unknown extra id appears),
//! - the matrix has duplicate ids or does not have exactly 82 rows,
//! - a mapped test name does not exist as a `fn <name>(` in the workspace,
//! - a deferred vector is not labelled with an `M2` / `M3` phase.
//!
//! Together with `cargo test --workspace` (all referenced tests pass) this
//! gives a machine-checked 82/82 coverage claim instead of a prose statement.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const SPEC_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/v0.2.1/a2a-v0.2-test-vectors.json"
));

#[derive(Clone, Copy)]
enum Coverage {
    /// Covered by a Rust test function that exists in the workspace.
    Test(&'static str),
    /// Frozen deferral with the owning phase (`M2...` or `M3...`).
    Deferred(&'static str),
}

/// The 82-vector matrix. Order follows the frozen corpus ordering.
const MATRIX: &[(&str, Coverage)] = &[
    (
        "V-01",
        Coverage::Test("v01_ownership_chain_accepts_valid_and_rejects_forgery_and_cross_org_keys"),
    ),
    (
        "V-02a",
        Coverage::Test("v02_key_rotation_routine_and_recovery_quorum"),
    ),
    (
        "V-02b",
        Coverage::Test("v02_key_rotation_routine_and_recovery_quorum"),
    ),
    (
        "V-03a",
        Coverage::Test("v03a_permanent_id_cannot_be_reused"),
    ),
    (
        "V-03b",
        Coverage::Deferred("M3-governance: inspection-plane write denial not in M1 scope"),
    ),
    (
        "V-04a",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-04b",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-04c",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-04d1",
        Coverage::Test("v25_and_v04d_commit_dual_boundaries_replay_and_approval_consumption"),
    ),
    (
        "V-04d2",
        Coverage::Test("v25_and_v04d_commit_dual_boundaries_replay_and_approval_consumption"),
    ),
    (
        "V-05a",
        Coverage::Test("v25n_v05a_v05b_reject_single_approval_digest_tamper_and_budget_overflow"),
    ),
    (
        "V-05b",
        Coverage::Test("v25n_v05a_v05b_reject_single_approval_digest_tamper_and_budget_overflow"),
    ),
    (
        "V-06a",
        Coverage::Deferred("M2-bounded-preauthorization: aggregate impact require_approval flow"),
    ),
    (
        "V-06b",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-06c",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-07",
        Coverage::Test("v07_v11b_capability_delegation_is_strictly_monotone"),
    ),
    (
        "V-08a",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-08b",
        Coverage::Test("v08b_v11a_v14a_envelope_domain_causality_and_loop_checks"),
    ),
    (
        "V-08c1",
        Coverage::Test("v08c1_c2_c3_hop_deadline_and_rate_limits_are_independent"),
    ),
    (
        "V-08c2",
        Coverage::Test("v08c1_c2_c3_hop_deadline_and_rate_limits_are_independent"),
    ),
    (
        "V-08c3",
        Coverage::Test("v08c1_c2_c3_hop_deadline_and_rate_limits_are_independent"),
    ),
    (
        "V-09a",
        Coverage::Test(
            "v09_compensation_is_independently_idempotent_and_failure_requires_manual_action",
        ),
    ),
    (
        "V-09b1",
        Coverage::Test(
            "v09_compensation_is_independently_idempotent_and_failure_requires_manual_action",
        ),
    ),
    (
        "V-09b2",
        Coverage::Test(
            "v09_compensation_is_independently_idempotent_and_failure_requires_manual_action",
        ),
    ),
    (
        "V-10a1",
        Coverage::Test("v10_delivery_returns_original_receipt_and_rejects_conflicts_and_replays"),
    ),
    (
        "V-10a2",
        Coverage::Test("v10_delivery_returns_original_receipt_and_rejects_conflicts_and_replays"),
    ),
    (
        "V-10b",
        Coverage::Test("codec_enforces_strict_json_signature_expiry_and_hpke_hashes"),
    ),
    (
        "V-10c",
        Coverage::Test("codec_enforces_strict_json_signature_expiry_and_hpke_hashes"),
    ),
    (
        "V-11a",
        Coverage::Test("v11a_forged_or_missing_parent_is_rejected"),
    ),
    (
        "V-11b",
        Coverage::Test("v07_v11b_capability_delegation_is_strictly_monotone"),
    ),
    (
        "V-12a",
        Coverage::Test("v12_online_revocation_is_bound_fresh_and_fail_closed"),
    ),
    (
        "V-12b",
        Coverage::Test("v12_online_revocation_is_bound_fresh_and_fail_closed"),
    ),
    (
        "V-12c",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-12d",
        Coverage::Test("v12_online_revocation_is_bound_fresh_and_fail_closed"),
    ),
    (
        "V-13a",
        Coverage::Test("v13_revocation_requires_signature_evidence_and_monotonic_epoch"),
    ),
    (
        "V-13b",
        Coverage::Test("v13_revocation_requires_signature_evidence_and_monotonic_epoch"),
    ),
    (
        "V-14a",
        Coverage::Test("v08b_v11a_v14a_envelope_domain_causality_and_loop_checks"),
    ),
    (
        "V-14b",
        Coverage::Deferred("M3-governance: governance-plane fork replay guard"),
    ),
    (
        "V-15",
        Coverage::Deferred("M3-fork: cross-network fork execution disabled in M1"),
    ),
    (
        "V-16a",
        Coverage::Test("v16_capability_card_verification_and_declarations"),
    ),
    (
        "V-16a2",
        Coverage::Test("v16_capability_card_verification_and_declarations"),
    ),
    (
        "V-16b",
        Coverage::Test("v16_capability_card_verification_and_declarations"),
    ),
    (
        "V-16c",
        Coverage::Test("v16_capability_card_verification_and_declarations"),
    ),
    (
        "V-17a1",
        Coverage::Test("v17_reconciliation_preserves_committed_fact_and_disputes_tampering"),
    ),
    (
        "V-17a2",
        Coverage::Test("v17_reconciliation_preserves_committed_fact_and_disputes_tampering"),
    ),
    (
        "V-17c1",
        Coverage::Test("v17_reconciliation_preserves_committed_fact_and_disputes_tampering"),
    ),
    (
        "V-17c2",
        Coverage::Test("v17_reconciliation_preserves_committed_fact_and_disputes_tampering"),
    ),
    (
        "V-18",
        Coverage::Deferred("M3-governance: sybil ballot weight is a governance concern"),
    ),
    (
        "V-19a",
        Coverage::Deferred("M3-governance: inspection-plane mutation denial"),
    ),
    (
        "V-19b",
        Coverage::Deferred("M3-governance: inspection evidence scope validation"),
    ),
    (
        "V-20a",
        Coverage::Deferred("M3-governance: emergency action expiry"),
    ),
    (
        "V-20a2",
        Coverage::Deferred("M3-governance: emergency scope enforcement"),
    ),
    (
        "V-20b",
        Coverage::Deferred("M3-governance: vote safety-floor enforcement"),
    ),
    ("V-21a", Coverage::Test("v21a_golden_is_byte_identical")),
    (
        "V-21b",
        Coverage::Test("v21b_rejects_extra_fields_instead_of_ignoring_them"),
    ),
    (
        "V-21c",
        Coverage::Test("v21c_rejects_missing_fields_and_missing_explicit_null"),
    ),
    (
        "V-21d",
        Coverage::Test("v21d_normalizes_only_decimal_strings_and_rejects_json_decimal_numbers"),
    ),
    (
        "V-21e",
        Coverage::Test("v21e_scopes_nfc_and_rejects_unknown_normalization_version"),
    ),
    (
        "V-21f",
        Coverage::Test("v21f_sorts_only_declared_unordered_arrays"),
    ),
    (
        "V-21g1",
        Coverage::Test("v21g_external_authorization_fields_are_not_digest_inputs"),
    ),
    (
        "V-21g2",
        Coverage::Test("v21g_external_authorization_fields_are_not_digest_inputs"),
    ),
    (
        "V-21h",
        Coverage::Test("v21h_rejects_wildcards_and_display_name_operations"),
    ),
    (
        "V-22a",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-22b",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-22c",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-22d",
        Coverage::Test("dispatch_failure_exits_and_adapter_capabilities_fail_closed"),
    ),
    (
        "V-23a",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-23b",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-23c",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-23c2",
        Coverage::Test("dispatch_failure_exits_and_adapter_capabilities_fail_closed"),
    ),
    (
        "V-23d",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-23e",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-23f",
        Coverage::Test("v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition"),
    ),
    (
        "V-23g",
        Coverage::Test(
            "v23g_commit_unknown_cannot_be_compensated_and_online_revocation_fails_closed",
        ),
    ),
    (
        "V-23h",
        Coverage::Test("query_and_commit_mirror_recovery_state_guards"),
    ),
    (
        "V-25",
        Coverage::Test("v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates"),
    ),
    (
        "V-25N",
        Coverage::Test("v25n_v05a_v05b_reject_single_approval_digest_tamper_and_budget_overflow"),
    ),
    (
        "P-01",
        Coverage::Test("p01_a_class_lightweight_path_and_pollution_rejection"),
    ),
    (
        "P-02",
        Coverage::Test("p02_p03_outbound_outbox_reconnects_and_duplicate_returns_cached_receipt"),
    ),
    (
        "P-03",
        Coverage::Test("p02_p03_outbound_outbox_reconnects_and_duplicate_returns_cached_receipt"),
    ),
    (
        "P-04",
        Coverage::Test("p04_bounded_delegation_succeeds_and_v11b_rejects_budget_escalation"),
    ),
    (
        "P-05",
        Coverage::Test("v08b_loop_is_rejected_and_p05_explicit_callback_is_allowed"),
    ),
];

fn spec_vector_ids() -> BTreeSet<String> {
    let value: serde_json::Value =
        serde_json::from_str(SPEC_JSON).expect("frozen test-vector JSON must parse");
    value["vectors"]
        .as_array()
        .expect("vectors array")
        .iter()
        .map(|vector| {
            vector["id"]
                .as_str()
                .expect("vector id is a string")
                .to_string()
        })
        .collect()
}

fn workspace_sources() -> String {
    let crates_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("crates");
    let mut files = Vec::new();
    collect_rs(&crates_dir, &mut files);
    files
        .iter()
        .filter_map(|path| fs::read_to_string(path).ok())
        .collect::<Vec<_>>()
        .join("\n")
}

fn collect_rs(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs(&path, files);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
}

#[test]
fn conformance_matrix_covers_all_82_frozen_vectors() {
    let source = workspace_sources();
    let spec_ids = spec_vector_ids();
    assert_eq!(spec_ids.len(), 82, "frozen corpus must contain 82 vectors");

    let matrix_ids: Vec<String> = MATRIX.iter().map(|(id, _)| (*id).to_string()).collect();
    let matrix_set: BTreeSet<String> = matrix_ids.iter().cloned().collect();
    assert_eq!(
        matrix_set.len(),
        MATRIX.len(),
        "matrix contains duplicate vector ids"
    );
    assert_eq!(
        MATRIX.len(),
        82,
        "matrix must have one row per frozen vector"
    );

    let missing: Vec<_> = spec_ids.difference(&matrix_set).collect();
    assert!(
        missing.is_empty(),
        "vectors missing from conformance matrix: {missing:?}"
    );
    let extra: Vec<_> = matrix_set.difference(&spec_ids).collect();
    assert!(
        extra.is_empty(),
        "matrix references unknown vector ids: {extra:?}"
    );

    let mut covered = 0usize;
    let mut deferred = 0usize;
    for (id, coverage) in MATRIX {
        match coverage {
            Coverage::Test(name) => {
                covered += 1;
                assert!(
                    source.contains(&format!("fn {name}(")),
                    "vector {id} maps to missing Rust test `{name}`"
                );
            }
            Coverage::Deferred(reason) => {
                deferred += 1;
                assert!(
                    reason.starts_with("M2") || reason.starts_with("M3"),
                    "vector {id} deferral must name an M2/M3 phase, got `{reason}`"
                );
            }
        }
    }
    assert_eq!(covered + deferred, 82);
    assert_eq!(deferred, 10, "expected 10 frozen M2/M3 deferrals");
    assert_eq!(covered, 72, "expected 72 vectors covered by live tests");
}
