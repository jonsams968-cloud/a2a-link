# A2A-Link v0.2.1 Conformance Matrix

This document is the human-readable mirror of the machine-checked matrix in
`crates/a2a-conformance/tests/conformance_matrix.rs`. The test parses the frozen
corpus `spec/v0.2.1/a2a-v0.2-test-vectors.json`, asserts all **82/82** vectors are
present exactly once, and verifies that every mapped Rust test function exists in
the workspace (`cargo test --workspace` proves those tests pass).

- Frozen vectors: **82**
- Covered by live Rust tests: **72**
- Frozen M2/M3 deferrals: **10**

## Matrix

| Vector | Title | Coverage | Target / phase |
|---|---|---|---|
| `V-01` | Multi-instance forged human attribution | `test` | `v01_ownership_chain_accepts_valid_and_rejects_forgery_and_cross_org_keys` |
| `V-02a` | Key rotation chain broken | `test` | `v02_key_rotation_routine_and_recovery_quorum` |
| `V-02b` | Old key revoked | `test` | `v02_key_rotation_routine_and_recovery_quorum` |
| `V-03a` | Permanent ID reuse | `test` | `v03a_permanent_id_cannot_be_reused` |
| `V-03b` | Inspection attempts direct governance write | `deferred` | M3-governance: inspection-plane write denial not in M1 scope |
| `V-04a` | Approval TOCTOU: params changed after approval | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-04b` | Approval TOCTOU: key state changed after approval | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-04c` | Approval expired | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-04d1` | Exact idempotent replay returns original receipt | `test` | `v25_and_v04d_commit_dual_boundaries_replay_and_approval_consumption` |
| `V-04d2` | Approval reused by a different task | `test` | `v25_and_v04d_commit_dual_boundaries_replay_and_approval_consumption` |
| `V-05a` | Approval display tamper | `test` | `v25n_v05a_v05b_reject_single_approval_digest_tamper_and_budget_overflow` |
| `V-05b` | Execution exceeds approved budget | `test` | `v25n_v05a_v05b_reject_single_approval_digest_tamper_and_budget_overflow` |
| `V-06a` | High-risk split accumulates over threshold | `deferred` | M2-bounded-preauthorization: aggregate impact require_approval flow |
| `V-06b` | Split breaches hard trace budget | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-06c` | Checkpoint sequence stale | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-07` | Delegation privilege escalation | `test` | `v07_v11b_capability_delegation_is_strictly_monotone` |
| `V-08a` | Unauthorized dangerous action | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-08b` | Disallowed causal loop | `test` | `v08b_v11a_v14a_envelope_domain_causality_and_loop_checks` |
| `V-08c1` | Hop limit exceeded | `test` | `v08c1_c2_c3_hop_deadline_and_rate_limits_are_independent` |
| `V-08c2` | Deadline exceeded | `test` | `v08c1_c2_c3_hop_deadline_and_rate_limits_are_independent` |
| `V-08c3` | Concurrency/rate limit | `test` | `v08c1_c2_c3_hop_deadline_and_rate_limits_are_independent` |
| `V-09a` | Compensation unrecoverable | `test` | `v09_compensation_is_independently_idempotent_and_failure_requires_manual_action` |
| `V-09b1` | Compensation exact replay | `test` | `v09_compensation_is_independently_idempotent_and_failure_requires_manual_action` |
| `V-09b2` | Compensation key collision with different payload | `test` | `v09_compensation_is_independently_idempotent_and_failure_requires_manual_action` |
| `V-10a1` | Duplicate delivery returns cached result | `test` | `v10_delivery_returns_original_receipt_and_rejects_conflicts_and_replays` |
| `V-10a2` | Nonce reuse with different message | `test` | `v10_delivery_returns_original_receipt_and_rejects_conflicts_and_replays` |
| `V-10b` | Envelope signature tamper | `test` | `codec_enforces_strict_json_signature_expiry_and_hpke_hashes` |
| `V-10c` | Message expired | `test` | `codec_enforces_strict_json_signature_expiry_and_hpke_hashes` |
| `V-11a` | Causation chain forged/missing parent | `test` | `v11a_forged_or_missing_parent_is_rejected` |
| `V-11b` | Child exceeds parent budget | `test` | `v07_v11b_capability_delegation_is_strictly_monotone` |
| `V-12a` | Online revocation query returns revoked | `test` | `v12_online_revocation_is_bound_fresh_and_fail_closed` |
| `V-12b` | Revocation query unreachable/stale | `test` | `v12_online_revocation_is_bound_fresh_and_fail_closed` |
| `V-12c` | Grant revocation epoch stale | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-12d` | Async notice not arrived, no online query (model) | `test` | `v12_online_revocation_is_bound_fresh_and_fail_closed` |
| `V-13a` | Unsigned revocation notice | `test` | `v13_revocation_requires_signature_evidence_and_monotonic_epoch` |
| `V-13b` | Signed epoch rollback | `test` | `v13_revocation_requires_signature_evidence_and_monotonic_epoch` |
| `V-14a` | Cross-network normal message replay | `test` | `v08b_v11a_v14a_envelope_domain_causality_and_loop_checks` |
| `V-14b` | Governance-plane fork replay | `deferred` | M3-governance: governance-plane fork replay guard |
| `V-15` | Fork execution (M1 disabled / M3 deferred) | `deferred` | M3-fork: cross-network fork execution disabled in M1 |
| `V-16a` | CapabilityCard invalid signature | `test` | `v16_capability_card_verification_and_declarations` |
| `V-16a2` | CapabilityCard provider mismatch | `test` | `v16_capability_card_verification_and_declarations` |
| `V-16b` | CapabilityCard lease expired | `test` | `v16_capability_card_verification_and_declarations` |
| `V-16c` | CapabilityCard declaration mismatch | `test` | `v16_capability_card_verification_and_declarations` |
| `V-17a1` | Receipt signature tampered | `test` | `v17_reconciliation_preserves_committed_fact_and_disputes_tampering` |
| `V-17a2` | Receipt chain reference tampered | `test` | `v17_reconciliation_preserves_committed_fact_and_disputes_tampering` |
| `V-17c1` | Cross-org dangerous op missing counter-signature | `test` | `v17_reconciliation_preserves_committed_fact_and_disputes_tampering` |
| `V-17c2` | Present but invalid counter-signature | `test` | `v17_reconciliation_preserves_committed_fact_and_disputes_tampering` |
| `V-18` | Sybil duplicate ballot | `deferred` | M3-governance: sybil ballot weight is a governance concern |
| `V-19a` | Inspection attempts governance mutation | `deferred` | M3-governance: inspection-plane mutation denial |
| `V-19b` | Inspection evidence invalid/out of scope | `deferred` | M3-governance: inspection evidence scope validation |
| `V-20a` | Emergency action expired | `deferred` | M3-governance: emergency action expiry |
| `V-20a2` | Emergency scope exceeded | `deferred` | M3-governance: emergency scope enforcement |
| `V-20b` | Vote breaches safety floor | `deferred` | M3-governance: vote safety-floor enforcement |
| `V-21a` | operation_digest golden (16 fields) | `test` | `v21a_golden_is_byte_identical` |
| `V-21b` | Digest input extra field rejected | `test` | `v21b_rejects_extra_fields_instead_of_ignoring_them` |
| `V-21c` | Digest input missing field / implicit null | `test` | `v21c_rejects_missing_fields_and_missing_explicit_null` |
| `V-21d` | Digest input JSON number / non-canonical decimal | `test` | `v21d_normalizes_only_decimal_strings_and_rejects_json_decimal_numbers` |
| `V-21e` | Unsupported normalization_version / undeclared NFC | `test` | `v21e_scopes_nfc_and_rejects_unknown_normalization_version` |
| `V-21f` | Unordered arrays canonicalize; ordered arrays do not | `test` | `v21f_sorts_only_declared_unordered_arrays` |
| `V-21g1` | Excluded fields do not change digest | `test` | `v21g_external_authorization_fields_are_not_digest_inputs` |
| `V-21g2` | Digest unchanged still requires re-auth on policy change | `test` | `v21g_external_authorization_fields_are_not_digest_inputs` |
| `V-21h` | Wildcard resource / display-name operation | `test` | `v21h_rejects_wildcards_and_display_name_operations` |
| `V-22a` | Stale fence, not dispatched | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-22b` | Stale fence, dispatched/unknown | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-22c` | Epoch and fencing token not mutually derivable | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-22d` | Adapter cannot fence -> manual only | `test` | `dispatch_failure_exits_and_adapter_capabilities_fail_closed` |
| `V-23a` | Commit result uncertain -> commit_unknown | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-23b` | Authoritative proof committed | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-23c` | Authoritative proof not committed | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-23c2` | No authoritative query capability -> manual | `test` | `dispatch_failure_exits_and_adapter_capabilities_fail_closed` |
| `V-23d` | Transient query failure -> keep unknown | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-23e` | Recovery deadline / conflicting evidence | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-23f` | Illegal: unknown -> commit_intent replay | `test` | `v22_v23_dispatch_exits_authoritative_recovery_and_illegal_transition` |
| `V-23g` | Illegal: unknown -> compensating | `test` | `v23g_commit_unknown_cannot_be_compensated_and_online_revocation_fails_closed` |
| `V-23h` | Illegal: terminal -> commit_intent | `test` | `query_and_commit_mirror_recovery_state_guards` |
| `V-25` | Cross-org dual-human dangerous op full chain | `test` | `v25_v04_v06_v12_dangerous_path_dual_approval_and_negative_gates` |
| `V-25N` | Only one approval -> dual-control required | `test` | `v25n_v05a_v05b_reject_single_approval_digest_tamper_and_budget_overflow` |
| `P-01` | Two-org A-class read-only | `test` | `p01_a_class_lightweight_path_and_pollution_rejection` |
| `P-02` | Outbound WSS relay offline reconnect | `test` | `p02_p03_outbound_outbox_reconnects_and_duplicate_returns_cached_receipt` |
| `P-03` | Duplicate delivery returns original receipt | `test` | `p02_p03_outbound_outbox_reconnects_and_duplicate_returns_cached_receipt` |
| `P-04` | Bounded A->B->C delegation | `test` | `p04_bounded_delegation_succeeds_and_v11b_rejects_budget_escalation` |
| `P-05` | Explicitly allowed A->B->A callback | `test` | `v08b_loop_is_rejected_and_p05_explicit_callback_is_allowed` |

## Deferred vectors (frozen)

These vectors are outside the M1 vertical slice by design and are tracked for
M2 (bounded pre-authorization) and M3 (70/30 governance), per the roadmap.

- `V-03b` — Inspection attempts direct governance write: M3-governance: inspection-plane write denial not in M1 scope
- `V-06a` — High-risk split accumulates over threshold: M2-bounded-preauthorization: aggregate impact require_approval flow
- `V-14b` — Governance-plane fork replay: M3-governance: governance-plane fork replay guard
- `V-15` — Fork execution (M1 disabled / M3 deferred): M3-fork: cross-network fork execution disabled in M1
- `V-18` — Sybil duplicate ballot: M3-governance: sybil ballot weight is a governance concern
- `V-19a` — Inspection attempts governance mutation: M3-governance: inspection-plane mutation denial
- `V-19b` — Inspection evidence invalid/out of scope: M3-governance: inspection evidence scope validation
- `V-20a` — Emergency action expired: M3-governance: emergency action expiry
- `V-20a2` — Emergency scope exceeded: M3-governance: emergency scope enforcement
- `V-20b` — Vote breaches safety floor: M3-governance: vote safety-floor enforcement

